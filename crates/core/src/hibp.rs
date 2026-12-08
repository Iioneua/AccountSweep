//! Breach check against Have I Been Pwned's public breach catalog.
//!
//! The whole catalog is downloaded (no API key, nothing about the user is
//! sent), cached for 24 hours and matched locally by the site's registrable
//! domain (SPEC §11.1). Items without a domain (mail sent through a bulk
//! relay) can't be checked and are counted as "not checked", never as "no
//! breach". Connected apps and sign-in alerts are grants at Google or
//! Microsoft, not accounts at a site, so they aren't matched either.

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::classify::registrable_domain;
use crate::error::{Error, Result};
use crate::model::Breach;
use crate::net::Fetch;
use crate::output::ErrorCode;
use crate::rules::{is_query_safe_domain, rules};
use crate::store::{BreachCounts, Store};

/// The public catalog of all breaches (HIBP API v3, no key needed).
pub const CATALOG_URL: &str = "https://haveibeenpwned.com/api/v3/breaches";

/// How long a downloaded catalog is used before it is downloaded again.
pub const CATALOG_MAX_AGE: Duration = Duration::hours(24);

/// HIBP's data is licensed CC BY 4.0, which asks for this credit wherever
/// it is shown.
pub const ATTRIBUTION: &str = "Breach data: Have I Been Pwned (haveibeenpwned.com), CC BY 4.0.";

/// More entries than this means the download isn't the catalog.
const MAX_BREACHES: usize = 50_000;
const MAX_TEXT_LEN: usize = 100;
const MAX_DATA_CLASSES: usize = 60;

/// One catalog entry as HIBP sends it. Unknown fields are ignored: this is
/// someone else's API and may grow.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawBreach {
    name: String,
    title: String,
    #[serde(default)]
    domain: Option<String>,
    breach_date: String,
    added_date: String,
    #[serde(default)]
    pwn_count: u64,
    #[serde(default)]
    data_classes: Vec<String>,
    #[serde(default)]
    is_verified: bool,
    #[serde(default)]
    is_fabricated: bool,
    #[serde(default)]
    is_spam_list: bool,
    #[serde(default)]
    is_retired: bool,
    #[serde(default)]
    is_malware: bool,
    #[serde(default)]
    is_stealer_log: bool,
}

/// Printable text of at most `MAX_TEXT_LEN` characters, or `None`.
fn clean_text(raw: &str) -> Option<String> {
    let text: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_LEN)
        .collect();
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// The `YYYY-MM-DD` at the start of an HIBP date or timestamp.
fn day(raw: &str) -> Option<String> {
    let d = raw.get(..10)?;
    let b = d.as_bytes();
    let shape = b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
    shape.then(|| d.to_string())
}

/// The site domain a breach is matched on: registrable, then aliased like
/// sender domains, so `facebookmail.com` and `facebook.com` agree.
fn breach_domain(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if !is_query_safe_domain(&host) {
        return None;
    }
    let registrable = registrable_domain(&host);
    Some(
        rules()
            .senders
            .aliases
            .get(&registrable)
            .cloned()
            .unwrap_or(registrable),
    )
}

fn unreadable(detail: impl std::fmt::Display) -> Error {
    Error::coded(
        ErrorCode::Network,
        format!("the breach catalog from haveibeenpwned.com could not be read: {detail}"),
    )
}

/// Parse the catalog, keeping only breaches that say something about an
/// account at a site: with a usable domain, and not fabricated, a spam
/// list, retired, malware or a stealer log (those name no breached site).
pub fn parse_catalog(bytes: &[u8]) -> Result<Vec<Breach>> {
    let raw: Vec<RawBreach> = serde_json::from_slice(bytes).map_err(unreadable)?;
    if raw.len() > MAX_BREACHES {
        return Err(unreadable(format!("more than {MAX_BREACHES} entries")));
    }
    Ok(raw
        .into_iter()
        .filter(|b| {
            !(b.is_fabricated || b.is_spam_list || b.is_retired || b.is_malware || b.is_stealer_log)
        })
        .filter_map(|b| {
            Some(Breach {
                name: clean_text(&b.name)?,
                title: clean_text(&b.title)?,
                domain: breach_domain(b.domain.as_deref()?)?,
                breach_date: day(&b.breach_date)?,
                added_date: day(&b.added_date)?,
                pwn_count: b.pwn_count,
                data_classes: b
                    .data_classes
                    .iter()
                    .filter_map(|c| clean_text(c))
                    .take(MAX_DATA_CLASSES)
                    .collect(),
                verified: b.is_verified,
                matched_by: None,
            })
        })
        .collect())
}

/// Result of `accountsweep breaches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    /// Day the catalog in use was downloaded (YYYY-MM-DD).
    pub catalog_date: String,
    /// Whether it was downloaded by this run.
    pub downloaded: bool,
    /// Item counts.
    #[serde(flatten)]
    pub counts: BreachCounts,
    /// Problems that didn't stop the check.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn timestamp(t: OffsetDateTime) -> String {
    t.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// Check every item against the catalog, downloading it first when there
/// is no copy younger than [`CATALOG_MAX_AGE`]. When a download fails, an
/// older copy is used (with a warning); without any copy the check fails.
pub fn check(store: &Store, fetch: &dyn Fetch, now: OffsetDateTime) -> Result<CheckReport> {
    let fetched_at = store.catalog_fetched_at()?;
    let fresh = fetched_at
        .as_deref()
        .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        .is_some_and(|t| t <= now && now - t < CATALOG_MAX_AGE);
    let mut warnings = Vec::new();
    let mut downloaded = false;
    if !fresh {
        match fetch.get(CATALOG_URL).and_then(|b| parse_catalog(&b)) {
            Ok(catalog) => {
                store.replace_catalog(&catalog, &timestamp(now))?;
                downloaded = true;
            }
            Err(e) if fetched_at.is_some() => warnings.push(format!(
                "couldn't download a newer breach catalog ({e}); used the copy from {}",
                fetched_at.as_deref().and_then(day).unwrap_or_default()
            )),
            Err(e) => {
                return Err(Error::coded(
                    ErrorCode::Network,
                    format!(
                        "{e}. To finish without a breach check, run `accountsweep skip breaches`."
                    ),
                ));
            }
        }
    }
    let counts = store.match_breaches(&timestamp(now))?;
    let catalog_date = store
        .catalog_fetched_at()?
        .as_deref()
        .and_then(day)
        .unwrap_or_default();
    Ok(CheckReport {
        catalog_date,
        downloaded,
        counts,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A catalog entry as HIBP sends it, with the `flag` field (if any) set.
    fn entry(name: &str, domain: &str, flag: &str) -> String {
        let json = format!(
            r#"{{"Name":"{name}","Title":"{name} title","Domain":"{domain}","BreachDate":"2024-03-01","AddedDate":"2024-04-02T10:00:00Z","ModifiedDate":"2024-04-02T10:00:00Z","PwnCount":1200,"Description":"<p>ignored</p>","DataClasses":["Email addresses","Passwords"],"IsVerified":true,"IsFabricated":false,"IsSensitive":false,"IsRetired":false,"IsSpamList":false,"IsMalware":false,"IsSubscriptionFree":false,"IsStealerLog":false,"NewField":1}}"#
        );
        if flag.is_empty() {
            return json;
        }
        let off = format!(r#""{flag}":false"#);
        assert!(json.contains(&off), "{flag}");
        json.replace(&off, &format!(r#""{flag}":true"#))
    }

    fn parse(entries: &[String]) -> Vec<Breach> {
        parse_catalog(format!("[{}]", entries.join(",")).as_bytes()).expect("parses")
    }

    #[test]
    fn keeps_site_breaches_and_reads_their_fields() {
        let got = parse(&[entry("ExampleShop", "Mail.Shop.Example", "")]);
        assert_eq!(
            got,
            vec![Breach {
                name: "ExampleShop".into(),
                title: "ExampleShop title".into(),
                domain: "shop.example".into(),
                breach_date: "2024-03-01".into(),
                added_date: "2024-04-02".into(),
                pwn_count: 1200,
                data_classes: vec!["Email addresses".into(), "Passwords".into()],
                verified: true,
                matched_by: None,
            }]
        );
    }

    #[test]
    fn skips_entries_that_name_no_breached_site() {
        let got = parse(&[
            entry("NoDomain", "", ""),
            entry("Fabricated", "a.example", "IsFabricated"),
            entry("Spam", "b.example", "IsSpamList"),
            entry("Retired", "c.example", "IsRetired"),
            entry("Malware", "d.example", "IsMalware"),
            entry("Stealer", "e.example", "IsStealerLog"),
            entry("BadDomain", "not a domain", ""),
            entry("Kept", "f.example", ""),
        ]);
        let names: Vec<&str> = got.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, ["Kept"]);
    }

    #[test]
    fn breach_domains_follow_sender_aliases() {
        let got = parse(&[entry("Facebook", "facebookmail.com", "")]);
        assert_eq!(got[0].domain, "facebook.com");
    }

    #[test]
    fn rejects_what_is_not_a_catalog() {
        for bad in ["", "{}", "<html>", r#"[{"Name":1}]"#] {
            let err = parse_catalog(bad.as_bytes()).expect_err(bad);
            assert_eq!(err.code(), ErrorCode::Network);
        }
    }

    #[test]
    fn reads_only_well_formed_days() {
        assert_eq!(day("2024-03-01T10:00:00Z").as_deref(), Some("2024-03-01"));
        assert_eq!(day("2024-03-01").as_deref(), Some("2024-03-01"));
        assert_eq!(day("2024/03/01"), None);
        assert_eq!(day("short"), None);
    }
}

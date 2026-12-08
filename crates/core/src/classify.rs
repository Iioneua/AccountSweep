//! Pure classification functions: parse a sender, decide which site it
//! belongs to, categorise a subject, recognise security alerts, parse dates.
//!
//! Nothing here touches storage or the network, so it is easy to test.

use time::format_description::well_known::{Rfc2822, Rfc3339};
use time::{Date, OffsetDateTime};

use crate::rules::{AlertKind, AlertRule, Category, Rules};

/// A parsed `From` header. Kept in memory only, never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    /// Lowercase local part (before `@`), used only to match alert senders.
    pub local: String,
    /// Lowercase sender host (part after `@`).
    pub host: String,
    /// Display name, if any (cleaned).
    pub display_name: Option<String>,
}

/// Maximum length kept for display names and captured labels.
const MAX_NAME_LEN: usize = 60;

fn clean_name(raw: &str) -> Option<String> {
    let collapsed: String = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let cleaned: String = collapsed
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_LEN)
        .collect();
    let cleaned = cleaned.trim().to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn is_valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && !host.starts_with('.')
        && !host.contains("..")
        && host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

/// Parse a `From` header such as `Example Shop <no-reply@shop.example>`.
pub fn parse_from(from: &str) -> Option<Sender> {
    let (name, addr) = match from.rfind('<') {
        Some(start) => {
            let rest = &from[start + 1..];
            let end = rest.find('>')?;
            (Some(&from[..start]), &rest[..end])
        }
        None => (None, from),
    };
    let (local, host) = addr.trim().rsplit_once('@')?;
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !is_valid_host(&host) {
        return None;
    }
    Some(Sender {
        local: local.trim().to_ascii_lowercase(),
        host,
        display_name: name.and_then(clean_name),
    })
}

/// Where a sender belongs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderClass {
    /// Personal mail (freemail provider): ignored entirely.
    Personal,
    /// A site or service.
    Site {
        /// Registrable domain of the site; `None` for mail sent via a bulk relay.
        domain: Option<String>,
        /// Display name for the site.
        site: String,
    },
    /// One publication on a newsletter platform.
    Publication {
        /// Registrable domain of the platform.
        platform: String,
        /// What groups its mail: the publication's address on platforms
        /// that send from one per publication, else its name in lowercase.
        key: String,
        /// Publication name.
        site: String,
    },
}

/// Registrable domain (eTLD+1) of a host, using the Public Suffix List.
pub fn registrable_domain(host: &str) -> String {
    psl::domain_str(host).unwrap_or(host).to_string()
}

/// Whether a display name says nothing about the site ("No-Reply",
/// "Support", "Team"). Prefixes match whole words only, so a brand like
/// "Informed" isn't mistaken for "Info".
fn is_generic_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const GENERIC_PREFIXES: [&str; 9] = [
        "no-reply",
        "noreply",
        "no reply",
        "do not reply",
        "donotreply",
        "notification",
        "notifications",
        "info",
        "support",
    ];
    lower == "team"
        || GENERIC_PREFIXES.iter().any(|g| {
            lower
                .strip_prefix(g)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
        })
}

/// Words brands put around their name in a display name, longest first.
const NAME_PREFIXES: [&str; 1] = ["the "];
const NAME_SUFFIXES: [&str; 10] = [
    " customer success team",
    " customer success",
    " customer support",
    " customer service",
    " success team",
    " support team",
    " support",
    " notifications",
    " billing",
    " team",
];

/// `name` without one known prefix or suffix (case-insensitive), or `None`
/// if none matches or nothing would be left.
fn strip_affix(name: &str) -> Option<&str> {
    // ASCII lowercasing keeps byte offsets, and the affixes are ASCII, so
    // the cut always falls on a character boundary of `name`.
    let lower = name.to_ascii_lowercase();
    if let Some(p) = NAME_PREFIXES
        .iter()
        .find(|p| lower.starts_with(*p) && name.len() > p.len())
    {
        return Some(name[p.len()..].trim());
    }
    NAME_SUFFIXES
        .iter()
        .find(|s| lower.ends_with(*s) && name.len() > s.len())
        .map(|s| name[..name.len() - s.len()].trim())
}

fn alnum_lower(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// "Alex from Example" → "Example", but only when that part matches the
/// sending domain, so a name like "Letters from Home" is left alone.
fn brand_after_person<'a>(name: &'a str, domain: Option<&str>) -> Option<&'a str> {
    let label = alnum_lower(domain?.split('.').next()?);
    if label.len() < 3 {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    [" from ", " at "].iter().find_map(|sep| {
        let brand = name[lower.find(sep)? + sep.len()..].trim();
        let key = alnum_lower(brand);
        (key.len() >= 3 && (key.contains(&label) || label.contains(&key))).then_some(brand)
    })
}

/// The site name for a display name: without "The …", "… Team" and the
/// like, or `None` when nothing meaningful is left.
fn site_name(display: &str, domain: Option<&str>) -> Option<String> {
    let mut name = brand_after_person(display, domain).unwrap_or(display);
    while let Some(shorter) = strip_affix(name) {
        name = shorter;
    }
    (!name.is_empty() && !is_generic_name(name)).then(|| name.to_string())
}

/// The site name for a domain: its brand name from `senders.toml`, else its
/// first label capitalised ("shop.example" → "Shop"). A label of up to three
/// letters is taken as an acronym ("esi.dz" → "ESI").
pub fn domain_name(domain: &str, rules: &Rules) -> String {
    if let Some(name) = rules.senders.names.get(domain) {
        return name.clone();
    }
    let label = domain.split('.').next().unwrap_or(domain);
    if label.is_empty() {
        return domain.to_string();
    }
    label_name(label)
}

/// A name for a bare label: capitalised ("shop" → "Shop"), or in capitals
/// when it is a word of up to three letters, taken as an acronym ("esi" →
/// "ESI").
fn label_name(label: &str) -> String {
    if (1..=3).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphabetic()) {
        return label.to_ascii_uppercase();
    }
    let mut chars = label.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Addresses a newsletter platform sends its own mail from, besides the
/// generic ones `is_generic_name` knows ("no-reply", "info", "support").
const PLATFORM_OWN_ADDRESSES: [&str; 12] = [
    "account", "accounts", "admin", "billing", "contact", "feedback", "hello", "help", "legal",
    "mail", "privacy", "security",
];

/// The publication a platform address belongs to (`examplepub` for
/// `examplepub@substack.com`), or `None` when the address is the
/// platform's own (`no-reply`, `substack`) or doesn't look like a
/// publication's.
fn publication_address(local: &str, platform: &str) -> Option<String> {
    let own = platform.split('.').next().unwrap_or(platform);
    let valid = (3..=40).contains(&local.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && local != own
        && !PLATFORM_OWN_ADDRESSES.contains(&local)
        && !is_generic_name(local);
    valid.then(|| local.to_string())
}

/// The registrable domain of `name` when it is a host name under a known
/// public suffix ("binance.com", "mail.openai.com"). Names that only look
/// like one ("Node.js") give `None`.
fn as_known_domain(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    let known =
        is_valid_host(&lower) && psl::suffix(lower.as_bytes()).is_some_and(|s| s.is_known());
    known.then(|| registrable_domain(&lower))
}

/// The site name for a connected app. Google sometimes names an app by its
/// domain ("binance.com"); that becomes the site's name ("Binance"), so the
/// app and the account read the same. Other names are kept as given.
pub fn app_site_name(label: &str, rules: &Rules) -> String {
    match as_known_domain(label) {
        Some(domain) => {
            let domain = rules.senders.aliases.get(&domain).unwrap_or(&domain);
            domain_name(domain, rules)
        }
        None => label.to_string(),
    }
}

/// A key for matching a connected app to a site item by name: lowercase
/// letters and digits only, and a domain counts as its first label, so
/// "OpenAI", "openai.com" and "Open AI" all give `openai`. `None` when fewer
/// than three characters are left, too little to match safely.
pub fn match_key(name: &str) -> Option<String> {
    let base = as_known_domain(name)
        .and_then(|d| d.split('.').next().map(str::to_string))
        .unwrap_or_else(|| name.to_string());
    let key = alnum_lower(&base);
    (key.len() >= 3).then_some(key)
}

/// The keys a site item is matched to connected apps by (see [`match_key`]):
/// its domain and its name. A publication on a newsletter platform is
/// matched by its own name only, not the platform's.
pub fn site_match_keys(site: &str, domain: Option<&str>, rules: &Rules) -> Vec<String> {
    let by_domain = domain
        .filter(|d| !rules.senders.platforms.contains(*d))
        .and_then(match_key);
    [by_domain, match_key(site)].into_iter().flatten().collect()
}

/// Decide which site a sender belongs to.
pub fn classify_sender(sender: &Sender, rules: &Rules) -> SenderClass {
    let registrable = registrable_domain(&sender.host);
    if rules.senders.freemail.contains(&registrable) {
        return SenderClass::Personal;
    }
    if rules.senders.relays.contains(&registrable) {
        return match sender
            .display_name
            .as_deref()
            .and_then(|n| site_name(n, None))
        {
            Some(site) => SenderClass::Site { domain: None, site },
            None => SenderClass::Personal,
        };
    }
    if rules.senders.platforms.contains(&registrable) {
        let name = sender
            .display_name
            .as_deref()
            .and_then(|n| site_name(n, Some(&registrable)));
        // Platforms that send from one address per publication: the address
        // groups its mail and names it when there is no display name (the
        // Gmail connector gives bare addresses).
        let address = if rules.senders.named_by_address.contains(&registrable) {
            publication_address(&sender.local, &registrable)
        } else {
            None
        };
        return match (name, address) {
            (Some(site), Some(key)) => SenderClass::Publication {
                platform: registrable,
                key,
                site,
            },
            (Some(site), None) => SenderClass::Publication {
                platform: registrable,
                key: site.to_lowercase(),
                site,
            },
            (None, Some(key)) => SenderClass::Publication {
                platform: registrable,
                site: label_name(&key),
                key,
            },
            // Without a name or a publication address, the mail is from the
            // platform itself.
            (None, None) => SenderClass::Site {
                site: domain_name(&registrable, rules),
                domain: Some(registrable),
            },
        };
    }
    let domain = rules
        .senders
        .aliases
        .get(&registrable)
        .cloned()
        .unwrap_or(registrable);
    // A known brand name wins over display names, so every item of a site
    // gets the same name whichever email created it.
    let site = rules
        .senders
        .names
        .get(&domain)
        .cloned()
        .or_else(|| {
            sender
                .display_name
                .as_deref()
                .and_then(|n| site_name(n, Some(&domain)))
        })
        .unwrap_or_else(|| domain_name(&domain, rules));
    SenderClass::Site {
        domain: Some(domain),
        site,
    }
}

/// Categorise a subject line. Returns `None` when no rule matches.
pub fn classify_subject(subject: &str, rules: &Rules) -> Option<Category> {
    let lower = subject.to_ascii_lowercase();
    rules
        .categories
        .iter()
        .find(|rule| rule.contains.iter().any(|p| lower.contains(p.as_str())))
        .map(|rule| rule.name)
}

/// A recognised security alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertMatch {
    /// Provider (`google`, `microsoft`).
    pub provider: String,
    /// What the alert reveals.
    pub kind: AlertKind,
    /// App or device name, when the subject contains it.
    pub label: Option<String>,
}

fn rule_covers(rule: &AlertRule, sender: &Sender) -> bool {
    rule.sender_host == sender.host
        && rule
            .sender_local
            .as_ref()
            .is_none_or(|local| *local == sender.local)
}

/// Recognise a security alert from its sender and subject.
pub fn match_alert(sender: &Sender, subject: &str, rules: &Rules) -> Option<AlertMatch> {
    // ASCII lowercasing keeps byte offsets identical, so captures can be sliced
    // from the original subject (preserving the app name's case).
    let lower = subject.to_ascii_lowercase();
    for rule in rules.alerts.iter().filter(|r| rule_covers(r, sender)) {
        let label = if let Some(suffix) = &rule.suffix {
            if !lower.ends_with(suffix.as_str()) {
                continue;
            }
            clean_name(&subject[..subject.len() - suffix.len()])
        } else if let Some(prefix) = &rule.prefix {
            if !lower.starts_with(prefix.as_str()) {
                continue;
            }
            clean_name(&subject[prefix.len()..])
        } else if let Some(phrase) = &rule.contains {
            if !lower.contains(phrase.as_str()) {
                continue;
            }
            None
        } else {
            continue;
        };
        return Some(AlertMatch {
            provider: rule.provider.clone(),
            kind: rule.kind,
            label,
        });
    }
    None
}

/// Whether any alert rule covers this sender. Mail from these senders is
/// classified by its subject, so it can't be placed without one.
pub fn is_alert_sender(sender: &Sender, rules: &Rules) -> bool {
    rules.alerts.iter().any(|r| rule_covers(r, sender))
}

/// Site domain of an alert provider.
pub fn provider_domain(provider: &str) -> &'static str {
    match provider {
        "microsoft" => "microsoft.com",
        _ => "google.com",
    }
}

/// Parse an email date in the formats connectors commonly return:
/// RFC 2822 (`Tue, 02 Mar 2021 10:00:00 +0000 (UTC)`), RFC 3339,
/// `YYYY-MM-DD`, or Unix time in seconds or milliseconds.
pub fn parse_date(raw: &str) -> Option<Date> {
    let mut s = raw.trim();
    if let Some(idx) = s.find(" (") {
        s = s[..idx].trim_end();
    }
    if let Ok(dt) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(dt.date());
    }
    if let Ok(dt) = OffsetDateTime::parse(s, &Rfc2822) {
        return Some(dt.date());
    }
    if s.len() >= 10 {
        let fmt = time::macros::format_description!("[year]-[month]-[day]");
        if let Ok(d) = Date::parse(&s[..10], &fmt) {
            return Some(d);
        }
    }
    if !s.is_empty() && s.len() <= 13 && s.chars().all(|c| c.is_ascii_digit()) {
        let n: i64 = s.parse().ok()?;
        let secs = if s.len() == 13 { n / 1000 } else { n };
        return OffsetDateTime::from_unix_timestamp(secs)
            .ok()
            .map(|d| d.date());
    }
    None
}

/// Gmail launched on 2004-04-01 (Unix milliseconds). Ids that decode to an
/// earlier time are not Gmail ids.
const GMAIL_LAUNCH_MS: i64 = 1_080_777_600_000;

/// The day encoded in a Gmail API message or thread id.
///
/// Gmail ids are 64-bit hex numbers whose upper bits hold the creation time
/// in Unix milliseconds (`id >> 20`). Google doesn't document this, so only
/// the day is used, and only when it is plausible: not before Gmail launched
/// and not after tomorrow (relative to `today`). Imported mail carries its
/// import time. Other ids (e.g. `<abc@shop.example>`) give `None`.
pub fn date_from_gmail_id(id: &str, today: Date) -> Option<Date> {
    let id = id.trim();
    if !(15..=16).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let ms = i64::try_from(u64::from_str_radix(id, 16).ok()? >> 20).ok()?;
    if ms < GMAIL_LAUNCH_MS {
        return None;
    }
    let date = OffsetDateTime::from_unix_timestamp(ms / 1000).ok()?.date();
    (date <= today.next_day()?).then_some(date)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::rules;

    fn sender(from: &str) -> Sender {
        parse_from(from).expect("parses")
    }

    #[test]
    fn parses_common_from_formats() {
        assert_eq!(
            sender("Example Shop <no-reply@shop.example>"),
            Sender {
                local: "no-reply".into(),
                host: "shop.example".into(),
                display_name: Some("Example Shop".into())
            }
        );
        assert_eq!(
            sender("\"Notes\" <HELLO@Mail.Notes.Example>").host,
            "mail.notes.example"
        );
        assert_eq!(sender("billing@shop.example").display_name, None);
        assert_eq!(parse_from("not an address"), None);
        assert_eq!(parse_from("x <bad@host>"), None);
        assert_eq!(parse_from("x <a@b..example>"), None);
    }

    #[test]
    fn groups_subdomains_and_ignores_personal_mail() {
        let r = rules();
        assert_eq!(
            classify_sender(&sender("Example Notes <a@mail.notes.example>"), r),
            SenderClass::Site {
                domain: Some("notes.example".into()),
                site: "Example Notes".into()
            }
        );
        assert_eq!(
            classify_sender(&sender("Alice <alice@gmail.com>"), r),
            SenderClass::Personal
        );
        assert_eq!(
            classify_sender(&sender("no-reply <a@facebookmail.com>"), r),
            SenderClass::Site {
                domain: Some("facebook.com".into()),
                site: "Facebook".into()
            }
        );
    }

    #[test]
    fn relay_mail_is_grouped_by_display_name() {
        let r = rules();
        assert_eq!(
            classify_sender(&sender("Example Game <bounce@em123.sendgrid.net>"), r),
            SenderClass::Site {
                domain: None,
                site: "Example Game".into()
            }
        );
        assert_eq!(
            classify_sender(&sender("<bounce@em123.sendgrid.net>"), r),
            SenderClass::Personal
        );
    }

    fn site_of(from: &str) -> String {
        match classify_sender(&sender(from), rules()) {
            SenderClass::Site { site, .. } | SenderClass::Publication { site, .. } => site,
            SenderClass::Personal => "<personal>".into(),
        }
    }

    #[test]
    fn cleans_site_names_from_display_names() {
        assert_eq!(site_of("Example Team <hi@shop.example>"), "Example");
        assert_eq!(site_of("Example Success Team <hi@shop.example>"), "Example");
        assert_eq!(
            site_of("Example Customer Success Team <hi@shop.example>"),
            "Example"
        );
        assert_eq!(
            site_of("The Example Game Team <hi@game.example>"),
            "Example Game"
        );
        assert_eq!(site_of("example support <help@shop.example>"), "example");
        assert_eq!(site_of("Example Shop <hi@shop.example>"), "Example Shop");
        // Nothing left: name from the domain.
        assert_eq!(site_of("Support Team <help@shop.example>"), "Shop");
        assert_eq!(site_of("The Team <hi@shop.example>"), "Shop");
        // Generic words match whole words only.
        assert_eq!(
            site_of("Informed Example <hi@informed.example>"),
            "Informed Example"
        );
        assert_eq!(site_of("Notifications <hi@shop.example>"), "Shop");
    }

    #[test]
    fn names_without_a_display_name_come_from_the_domain() {
        // Connectors often give only the address.
        assert_eq!(site_of("hello@mail.shop.example"), "Shop");
        assert_eq!(site_of("noreply@github.com"), "GitHub", "brand name table");
        assert_eq!(
            site_of("academy@hackthebox.com"),
            "Hack The Box",
            "brand name table"
        );
        assert_eq!(site_of("shellmates@abc.example"), "ABC", "short label");
        assert_eq!(site_of("hi@x1y.example"), "X1y", "digits are not acronyms");
        assert_eq!(site_of("hi@box.com"), "Box", "the table wins over the rule");
    }

    #[test]
    fn mail_domains_are_aliased_to_the_site() {
        let r = rules();
        for (from, domain, site) in [
            ("noreply@redditmail.com", "reddit.com", "Reddit"),
            ("hackers@hackerrankmail.com", "hackerrank.com", "HackerRank"),
            ("notify@mail.notion.so", "notion.com", "Notion"),
        ] {
            assert_eq!(
                classify_sender(&sender(from), r),
                SenderClass::Site {
                    domain: Some(domain.into()),
                    site: site.into()
                },
                "{from}"
            );
        }
    }

    #[test]
    fn a_brand_name_wins_over_the_display_name() {
        assert_eq!(site_of("GitHub Team <noreply@github.com>"), "GitHub");
        assert_eq!(
            site_of("Hack The Box Academy <academy@hackthebox.com>"),
            "Hack The Box"
        );
    }

    #[test]
    fn apps_named_by_their_domain_get_the_site_name() {
        let r = rules();
        assert_eq!(app_site_name("openai.com", r), "OpenAI");
        assert_eq!(app_site_name("binance.com", r), "Binance");
        assert_eq!(app_site_name("Example Planner", r), "Example Planner");
        assert_eq!(app_site_name("Node.js", r), "Node.js", "not a known suffix");
    }

    #[test]
    fn match_keys_ignore_case_spacing_and_the_domain_suffix() {
        assert_eq!(match_key("OpenAI").as_deref(), Some("openai"));
        assert_eq!(match_key("openai.com").as_deref(), Some("openai"));
        assert_eq!(match_key("mail.openai.com").as_deref(), Some("openai"));
        assert_eq!(match_key("Open AI").as_deref(), Some("openai"));
        assert_eq!(match_key("Example Mag").as_deref(), Some("examplemag"));
        assert_eq!(match_key("X"), None, "too short to match safely");
        assert_eq!(match_key("x.com"), None);
    }

    #[test]
    fn person_from_brand_keeps_the_brand_when_it_matches_the_domain() {
        assert_eq!(
            site_of("Alex from Example Notes <alex@mail.notes.example>"),
            "Example Notes"
        );
        assert_eq!(
            site_of("Sam at Example Shop <sam@shop.example>"),
            "Example Shop"
        );
        assert_eq!(
            site_of("Letters from Home <hi@letters.example>"),
            "Letters from Home"
        );
    }

    #[test]
    fn newsletter_platforms_give_one_item_per_publication() {
        let r = rules();
        assert_eq!(
            classify_sender(&sender("Example Weekly <exampleweekly@substack.com>"), r),
            SenderClass::Publication {
                platform: "substack.com".into(),
                key: "exampleweekly".into(),
                site: "Example Weekly".into()
            }
        );
        assert_eq!(
            classify_sender(&sender("Example Letters <hi@mail.beehiiv.com>"), r),
            SenderClass::Publication {
                platform: "beehiiv.com".into(),
                key: "example letters".into(),
                site: "Example Letters".into()
            }
        );
        // No usable name: the platform itself.
        assert_eq!(
            classify_sender(&sender("No-Reply <no-reply@substack.com>"), r),
            SenderClass::Site {
                domain: Some("substack.com".into()),
                site: "Substack".into()
            }
        );
    }

    #[test]
    fn publication_addresses_name_and_group_publications() {
        let r = rules();
        // A bare address (what the Gmail connector gives) still names the
        // publication, and keys it like the same mail with a display name.
        assert_eq!(
            classify_sender(&sender("exampleweekly@substack.com"), r),
            SenderClass::Publication {
                platform: "substack.com".into(),
                key: "exampleweekly".into(),
                site: "Exampleweekly".into()
            }
        );
        // A writer's name as display name: same key, so one item.
        assert_eq!(
            classify_sender(&sender("Alex Example <exampleweekly@substack.com>"), r),
            SenderClass::Publication {
                platform: "substack.com".into(),
                key: "exampleweekly".into(),
                site: "Alex Example".into()
            }
        );
        // The platform's own addresses stay the platform.
        for own in [
            "no-reply", "noreply", "info", "hello", "substack", "support",
        ] {
            assert_eq!(
                site_of(&format!("{own}@substack.com")),
                "Substack",
                "{own}@substack.com"
            );
        }
        // Platforms not named by address keep needing a display name.
        assert_eq!(site_of("examplepub@medium.com"), "Medium");
    }

    #[test]
    fn relay_names_are_cleaned_too() {
        assert_eq!(
            site_of("The Example Game Team <bounce@em1.sendgrid.net>"),
            "Example Game"
        );
        assert_eq!(site_of("Team <bounce@em1.sendgrid.net>"), "<personal>");
    }

    #[test]
    fn categorises_subjects() {
        let r = rules();
        assert_eq!(
            classify_subject("Welcome to Example Shop!", r),
            Some(Category::Welcome)
        );
        assert_eq!(
            classify_subject("Reset your password", r),
            Some(Category::PasswordReset)
        );
        assert_eq!(
            classify_subject("Your receipt #123", r),
            Some(Category::Receipt)
        );
        assert_eq!(classify_subject("Lunch tomorrow?", r), None);
    }

    #[test]
    fn recognises_google_alerts_and_keeps_app_name_case() {
        let r = rules();
        let google = sender("Google <no-reply@accounts.google.com>");
        let m = match_alert(
            &google,
            "Example Notes was granted access to your Google Account",
            r,
        )
        .expect("matches");
        assert_eq!(m.kind, AlertKind::ThirdPartyApp);
        assert_eq!(m.label.as_deref(), Some("Example Notes"));

        let m = match_alert(&google, "New sign-in on Windows", r).expect("matches");
        assert_eq!(m.kind, AlertKind::SignIn);
        assert_eq!(m.label.as_deref(), Some("Windows"));

        let m = match_alert(&google, "Security alert", r).expect("matches");
        assert_eq!(m.label, None);

        let shop = sender("Shop <security@shop.example>");
        assert_eq!(match_alert(&shop, "Security alert", r), None);
    }

    #[test]
    fn recognises_shared_account_data_notices_by_exact_sender() {
        let r = rules();
        let subject = "You shared some Google Account data with Example Planner";
        let m = match_alert(&sender("Google <noreply-accounts@google.com>"), subject, r)
            .expect("matches");
        assert_eq!(m.kind, AlertKind::ThirdPartyApp);
        assert_eq!(m.provider, "google");
        assert_eq!(m.label.as_deref(), Some("Example Planner"));

        // Other google.com senders are not alert senders.
        let other = sender("Google Payments <payments-noreply@google.com>");
        assert_eq!(match_alert(&other, subject, r), None);
        assert!(!is_alert_sender(&other, r));
        assert!(is_alert_sender(&sender("<noreply-accounts@google.com>"), r));
    }

    #[test]
    fn parses_dates_from_several_formats() {
        let d = |y, m, day| {
            Date::from_calendar_date(y, time::Month::try_from(m).expect("month"), day)
                .expect("date")
        };
        assert_eq!(
            parse_date("Tue, 02 Mar 2021 10:00:00 +0000 (UTC)"),
            Some(d(2021, 3, 2))
        );
        assert_eq!(parse_date("2024-08-14T09:30:00Z"), Some(d(2024, 8, 14)));
        assert_eq!(parse_date("2024-08-14"), Some(d(2024, 8, 14)));
        assert_eq!(parse_date("1723627800000"), Some(d(2024, 8, 14)));
        assert_eq!(parse_date("yesterday"), None);
    }

    fn day(y: i32, m: u8, d: u8) -> Date {
        Date::from_calendar_date(y, time::Month::try_from(m).expect("month"), d).expect("date")
    }

    /// A Gmail-style id for a Unix time in milliseconds.
    fn gmail_id(ms: u64) -> String {
        format!("{:x}", (ms << 20) | 0x5a3c1)
    }

    #[test]
    fn reads_the_day_from_gmail_ids() {
        let today = day(2026, 12, 5);
        // 2025-06-01T10:00:00Z
        assert_eq!(
            date_from_gmail_id("1972aef11005a3c1", today),
            Some(day(2025, 6, 1))
        );
        assert_eq!(
            date_from_gmail_id(" 1972AEF11005A3C1 ", today),
            Some(day(2025, 6, 1)),
            "case and surrounding spaces don't matter"
        );
        // 2004-06-01: 15 hex digits.
        let early = gmail_id(1_086_048_000_000);
        assert_eq!(early.len(), 15);
        assert_eq!(date_from_gmail_id(&early, today), Some(day(2004, 6, 1)));
    }

    #[test]
    fn ignores_ids_that_are_not_plausible_gmail_ids() {
        let today = day(2026, 12, 5);
        assert_eq!(date_from_gmail_id("<b1@shop.example>", today), None);
        assert_eq!(date_from_gmail_id("deadbeef", today), None);
        assert_eq!(date_from_gmail_id("", today), None);
        assert_eq!(date_from_gmail_id("1972aef11005a3c1ff", today), None);
        // Before Gmail launched (2001).
        assert_eq!(
            date_from_gmail_id(&gmail_id(1_000_000_000_000), today),
            None
        );
        // In the future (2030), but tomorrow is fine (time zones).
        assert_eq!(
            date_from_gmail_id(&gmail_id(1_893_456_000_000), today),
            None
        );
        assert_eq!(
            date_from_gmail_id(&gmail_id(1_796_515_200_000), today),
            Some(day(2026, 12, 6))
        );
    }
}

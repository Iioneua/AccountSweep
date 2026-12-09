//! News check (opt-in): recent security news about the sites found.
//!
//! GDELT's DOC 2.0 API (a public news index, no key) is searched for each
//! site's name together with words like "breach" or "hacked". It covers a
//! rolling window of the last 3 months only, so this finds recent incidents,
//! including ones Have I Been Pwned doesn't list yet. Only site names are
//! sent, and only after the user agreed; the question says so.
//!
//! GDELT asks for at most one request every 5 seconds, so searches are
//! paced, also across runs. One run does a few sites (about a minute at
//! most) and `next` hands out another run until every site is done, so the
//! agent's command never runs long.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Date, Duration, Month, OffsetDateTime};

use crate::classify::{domain_name, registrable_domain};
use crate::error::{Error, Result};
use crate::model::NewsMention;
use crate::net::Fetch;
use crate::output::ErrorCode;
use crate::rules::{is_query_safe_domain, rules};
use crate::store::Store;

const NEWS_TOML: &str = include_str!("../data/news.toml");

/// GDELT's DOC 2.0 API.
pub const API_URL: &str = "https://api.gdeltproject.org/api/v2/doc/doc";

/// GDELT asks for at most one request every 5 seconds.
pub const MIN_GAP: Duration = Duration::seconds(5);

/// A site's news is searched again after this long.
pub const RECHECK_AFTER: Duration = Duration::hours(24);

/// Most searches in one run of `accountsweep news`.
pub const MAX_SEARCHES_PER_RUN: usize = 6;

/// No new search starts after a run has taken this long.
pub const RUN_TIME_BUDGET: Duration = Duration::seconds(60);

/// Articles kept per site.
pub const KEEP_PER_SITE: usize = 3;

/// How results are labelled wherever they are shown.
pub const LABEL: &str = "news mention";

/// Credit for the news search, shown with its results.
pub const ATTRIBUTION: &str = "News search: The GDELT Project (gdeltproject.org).";

/// `meta` key: when the last request to GDELT started (RFC 3339).
const LAST_REQUEST_KEY: &str = "news_last_request_at";

const MAX_RECORDS: u32 = 75;
const MAX_TITLE_LEN: usize = 160;
const MAX_URL_LEN: usize = 500;
const MAX_NAME_LEN: usize = 60;
const MAX_WARNINGS: usize = 5;

/// The search terms and outlet ranking (`crates/core/data/news.toml`).
#[derive(Debug, Clone)]
pub struct NewsRules {
    /// Words that signal a security incident.
    pub terms: Vec<String>,
    /// Outlets ranked above other news sites.
    pub major_outlets: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewsFile {
    terms: Vec<String>,
    major_outlets: Vec<String>,
}

impl NewsRules {
    /// Parse and validate the news rules.
    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        let file: NewsFile = toml::from_str(text).map_err(|e| format!("news.toml: {e}"))?;
        if file.terms.is_empty() || file.terms.len() > 12 {
            return Err("news.toml: terms must list 1-12 words".into());
        }
        if let Some(bad) = file
            .terms
            .iter()
            .find(|t| !(3..=20).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_lowercase()))
        {
            return Err(format!(
                "news.toml: term '{bad}' must be 3-20 lowercase letters"
            ));
        }
        if let Some(bad) = file.major_outlets.iter().find(|d| !is_query_safe_domain(d)) {
            return Err(format!(
                "news.toml: outlet '{bad}' must be a lowercase domain ([a-z0-9.-])"
            ));
        }
        Ok(NewsRules {
            terms: file.terms,
            major_outlets: file.major_outlets.into_iter().collect(),
        })
    }
}

/// The embedded news rules (parsed once).
pub fn news_rules() -> &'static NewsRules {
    static RULES: OnceLock<NewsRules> = OnceLock::new();
    RULES.get_or_init(|| {
        NewsRules::parse(NEWS_TOML).expect("embedded news.toml is validated by tests")
    })
}

/// The time, and a way to wait. Tests use a clock that only pretends.
pub trait Clock {
    /// Now.
    fn now(&self) -> OffsetDateTime;
    /// Wait for `d`.
    fn sleep(&self, d: Duration);
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d.unsigned_abs());
    }
}

/// One site to search for: a registrable domain and the name used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Registrable domain (results are stored under it).
    pub domain: String,
    /// The name searched for.
    pub name: String,
}

/// Every site found (site items with a domain, once per domain). The name
/// is the most confident item's; for a newsletter platform, the platform's
/// own (its publications share its incidents), and for the mailbox's
/// provider its brand ("Google", not "Google (this Gmail account)").
pub fn sites(store: &Store) -> Result<Vec<Site>> {
    let r = rules();
    let mut by_domain: BTreeMap<String, String> = BTreeMap::new();
    // Most confident first, so the first name per domain wins.
    for a in store.accounts()? {
        let Some(domain) = a.domain.filter(|_| a.provider.is_none()) else {
            continue;
        };
        let mailbox = r
            .senders
            .mailbox
            .as_ref()
            .is_some_and(|m| m.domain == domain);
        let name = if mailbox || r.senders.platforms.contains(&domain) {
            domain_name(&domain, r)
        } else {
            a.site
        };
        by_domain.entry(domain).or_insert(name);
    }
    Ok(by_domain
        .into_iter()
        .map(|(domain, name)| Site { domain, name })
        .collect())
}

fn parse_time(t: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(t, &Rfc3339).ok()
}

fn timestamp(t: OffsetDateTime) -> String {
    t.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// Sites whose news wasn't searched in the last [`RECHECK_AFTER`].
pub fn pending_sites(store: &Store, now: OffsetDateTime) -> Result<Vec<Site>> {
    let checks = store.news_checks()?;
    Ok(sites(store)?
        .into_iter()
        .filter(|s| {
            let recent = checks
                .get(&s.domain)
                .and_then(|c| parse_time(&c.checked_at))
                .is_some_and(|t| t <= now && now - t < RECHECK_AFTER);
            !recent
        })
        .collect())
}

/// The name as it goes into the search: letters, digits, spaces and
/// `& . ' -` only (nothing that could change the query), or `None` when
/// fewer than 3 letters or digits are left.
pub fn search_name(name: &str) -> Option<String> {
    let kept: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "&.'-".contains(c) {
                c
            } else {
                ' '
            }
        })
        .collect();
    let cleaned = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    let letters = cleaned.chars().filter(|c| c.is_alphanumeric()).count();
    (letters >= 3 && cleaned.chars().count() <= MAX_NAME_LEN).then_some(cleaned)
}

/// Percent-encode everything but unreserved characters (RFC 3986), so a
/// space is `%20`, never `+`.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The GDELT query for a cleaned name: `"<name>" (breach OR hacked OR ...)`.
pub fn search_query(name: &str, rules: &NewsRules) -> String {
    format!("\"{name}\" ({})", rules.terms.join(" OR "))
}

/// The request URL for a cleaned name.
pub fn search_url(name: &str, rules: &NewsRules) -> String {
    format!(
        "{API_URL}?query={}&mode=artlist&format=json&maxrecords={MAX_RECORDS}&sort=hybridrel",
        percent_encode(&search_query(name, rules))
    )
}

/// One article as GDELT sends it. Unknown fields are ignored.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawArticle {
    #[serde(default)]
    url: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    seendate: String,
}

#[derive(Deserialize)]
struct ArtList {
    #[serde(default)]
    articles: Vec<RawArticle>,
}

/// Read GDELT's answer. GDELT reports a problem (a query it won't run, too
/// many requests) as plain text, so anything but JSON is an error that
/// quotes the start of that text.
pub fn parse_articles(bytes: &[u8]) -> std::result::Result<Vec<RawArticle>, String> {
    let text = String::from_utf8_lossy(bytes);
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice::<ArtList>(bytes)
        .map(|list| list.articles)
        .map_err(|_| {
            let said: String = text.chars().filter(|c| !c.is_control()).take(120).collect();
            format!("GDELT didn't return results: {}", said.trim())
        })
}

/// The day in GDELT's `seendate` ("20251023T101500Z" or an ISO time).
fn seen_day(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(char::is_ascii_digit).take(8).collect();
    if digits.len() < 8 {
        return None;
    }
    let year: i32 = digits[..4].parse().ok()?;
    let month: u8 = digits[4..6].parse().ok()?;
    let day: u8 = digits[6..8].parse().ok()?;
    let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()?;
    Some(format!("{date}"))
}

/// Whether `title` names `name` as whole words, ignoring case.
fn names(title: &str, name: &str) -> bool {
    let title = title.to_lowercase();
    let name = name.to_lowercase();
    let mut from = 0;
    while let Some(i) = title[from..].find(&name) {
        let start = from + i;
        let end = start + name.len();
        let before = title[..start].chars().next_back();
        let after = title[end..].chars().next();
        if !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric) {
            return true;
        }
        from = start + name.len().max(1);
    }
    false
}

/// Printable text of at most `max` characters.
fn clean(raw: &str, max: usize) -> String {
    let text: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.chars().take(max).collect()
}

/// The articles worth showing for `site`: titles that name it, from a
/// readable web address, ranked by outlet (the site's own domain, then major
/// outlets, then the rest) and date; at most [`KEEP_PER_SITE`].
pub fn rank(raw: Vec<RawArticle>, site: &Site, rules: &NewsRules) -> Vec<NewsMention> {
    let mut seen_titles = BTreeSet::new();
    let mut kept: Vec<NewsMention> = raw
        .into_iter()
        .filter_map(|a| {
            let url = a.url.trim();
            if url.len() > MAX_URL_LEN || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return None;
            }
            let parsed = Url::parse(url).ok()?;
            if !matches!(parsed.scheme(), "https" | "http") {
                return None;
            }
            let host = parsed.host_str()?.to_ascii_lowercase();
            if !is_query_safe_domain(&host) {
                return None;
            }
            let outlet = registrable_domain(&host);
            let title = clean(&a.title, MAX_TITLE_LEN);
            if title.is_empty() || !names(&title, &site.name) {
                return None;
            }
            if !seen_titles.insert(title.to_lowercase()) {
                return None;
            }
            let tier = if outlet == site.domain {
                0
            } else if rules.major_outlets.contains(&outlet) {
                1
            } else {
                2
            };
            Some(NewsMention {
                about: site.name.clone(),
                title,
                url: url.to_string(),
                outlet,
                seen_on: seen_day(&a.seendate)?,
                tier,
            })
        })
        .collect();
    kept.sort_by(|a, b| a.tier.cmp(&b.tier).then_with(|| b.seen_on.cmp(&a.seen_on)));
    kept.truncate(KEEP_PER_SITE);
    kept
}

/// Result of one `accountsweep news` run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NewsReport {
    /// Sites searched in this run.
    pub searched: u32,
    /// Of those, sites with at least one news mention.
    pub with_news: u32,
    /// Sites whose search failed (counted as "not checked").
    pub failed: u32,
    /// Sites whose name is too short to search.
    pub skipped: u32,
    /// Sites still to search (another run follows).
    pub left: u32,
    /// What went wrong, per site.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Wait until [`MIN_GAP`] has passed since the last request (never longer
/// than that, whatever the stored time says).
fn wait_for_gap(store: &Store, clock: &dyn Clock) -> Result<()> {
    if let Some(last) = store
        .meta_value(LAST_REQUEST_KEY)?
        .as_deref()
        .and_then(parse_time)
    {
        let wait = (last + MIN_GAP - clock.now()).min(MIN_GAP);
        if wait.is_positive() {
            clock.sleep(wait);
        }
    }
    Ok(())
}

/// When GDELT refuses the first search of a run (HTTP 429). It does so even
/// to a single request after a long pause when it's busy or limits the
/// user's network, so this isn't a pacing problem the tool can fix.
pub const REFUSED_MESSAGE: &str = "GDELT (the news index) is refusing requests from this network right now: it answered 429 Too Many Requests to the first search, although AccountSweep waits 5 seconds between searches. It often refuses most requests for hours. Nothing was recorded; try again later with `accountsweep news`. The rest of the sweep doesn't need it.";

/// When GDELT refuses a later search of a run (HTTP 429).
const SLOWED_DOWN_WARNING: &str = "GDELT stopped answering (429 Too Many Requests), so this run ended early; the sites left are searched in the next run.";

/// Search the news for the sites not searched yet: at most
/// [`MAX_SEARCHES_PER_RUN`], none starting after [`RUN_TIME_BUDGET`]. If
/// GDELT can't be reached at all, nothing is recorded and the run fails with
/// `NETWORK`; another failure after that only marks that site as not
/// checked. A refusal (HTTP 429) ends the run without marking the site: on
/// the first search it fails with [`REFUSED_MESSAGE`], later the sites left
/// wait for the next run.
pub fn run(store: &Store, fetch: &dyn Fetch, clock: &dyn Clock) -> Result<NewsReport> {
    let rules = news_rules();
    let start = clock.now();
    let mut report = NewsReport::default();
    let mut attempted = 0;
    for site in pending_sites(store, start)? {
        if attempted >= MAX_SEARCHES_PER_RUN || clock.now() - start >= RUN_TIME_BUDGET {
            break;
        }
        let Some(name) = search_name(&site.name) else {
            store.record_news(&site.domain, "skipped", &[], &timestamp(clock.now()))?;
            report.skipped += 1;
            continue;
        };
        wait_for_gap(store, clock)?;
        store.set_meta_value(LAST_REQUEST_KEY, Some(&timestamp(clock.now())))?;
        attempted += 1;
        let first = report.searched == 0 && report.failed == 0;
        let outcome = match fetch.get(&search_url(&name, rules)) {
            // GDELT refuses: this site isn't searched, and no other site is
            // tried (each would get the same answer).
            Err(Error::HttpStatus { status: 429, .. }) if first => {
                return Err(Error::coded(ErrorCode::Network, REFUSED_MESSAGE));
            }
            Err(Error::HttpStatus { status: 429, .. }) => {
                report.warnings.push(SLOWED_DOWN_WARNING.into());
                break;
            }
            Err(e) if first => {
                return Err(Error::coded(
                    ErrorCode::Network,
                    format!("{e}. Nothing was recorded; try again later with `accountsweep news`."),
                ));
            }
            Err(e) => Err(e.to_string()),
            Ok(body) => parse_articles(&body),
        };
        let now = timestamp(clock.now());
        match outcome {
            Ok(raw) => {
                let searched = Site {
                    name,
                    ..site.clone()
                };
                let kept = rank(raw, &searched, rules);
                report.searched += 1;
                report.with_news += u32::from(!kept.is_empty());
                store.record_news(&site.domain, "ok", &kept, &now)?;
            }
            Err(e) => {
                report.failed += 1;
                if report.warnings.len() < MAX_WARNINGS {
                    report.warnings.push(format!("{}: {e}", site.name));
                }
                store.record_news(&site.domain, "failed", &[], &now)?;
            }
        }
    }
    report.left = u32::try_from(pending_sites(store, clock.now())?.len()).unwrap_or(u32::MAX);
    Ok(report)
}

/// What the news check found so far, over every site searched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct NewsCounts {
    /// Sites searched.
    pub searched: u32,
    /// Sites with at least one news mention.
    pub with_news: u32,
    /// Sites that couldn't be searched (failed or name too short).
    pub not_checked: u32,
}

/// Counts over the stored news checks of the current sites.
pub fn counts(store: &Store) -> Result<NewsCounts> {
    let checks = store.news_checks()?;
    let mut c = NewsCounts::default();
    for site in sites(store)? {
        match checks.get(&site.domain) {
            Some(check) if check.status == "ok" => {
                c.searched += 1;
                c.with_news += u32::from(check.mentions > 0);
            }
            Some(_) => c.not_checked += 1,
            None => {}
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(name: &str, domain: &str) -> Site {
        Site {
            domain: domain.into(),
            name: name.into(),
        }
    }

    fn article(url: &str, title: &str, seen: &str) -> RawArticle {
        RawArticle {
            url: url.into(),
            title: title.into(),
            seendate: seen.into(),
        }
    }

    #[test]
    fn embedded_rules_are_valid() {
        let r = NewsRules::parse(NEWS_TOML).expect("valid");
        assert!(r.terms.contains(&"breach".to_string()));
        assert!(r.major_outlets.contains("bleepingcomputer.com"));
        assert!(NewsRules::parse("terms = [\"Breach\"]\nmajor_outlets = []").is_err());
        assert!(NewsRules::parse("terms = []\nmajor_outlets = []").is_err());
        assert!(
            NewsRules::parse("terms = [\"breach\"]\nmajor_outlets = [\"Bad Outlet\"]").is_err()
        );
    }

    #[test]
    fn names_are_cleaned_before_they_go_into_a_query() {
        assert_eq!(search_name("Example Shop").as_deref(), Some("Example Shop"));
        assert_eq!(search_name("AT&T").as_deref(), Some("AT&T"));
        assert_eq!(
            search_name("Shop\" OR (anything) -x").as_deref(),
            Some("Shop OR anything -x")
        );
        assert_eq!(search_name("Café Paris").as_deref(), Some("Café Paris"));
        assert_eq!(search_name("X1"), None, "too short to search");
        assert_eq!(search_name("\"\"  ()"), None);
        assert_eq!(search_name(&"a".repeat(61)), None);
    }

    #[test]
    fn queries_are_percent_encoded() {
        let r = NewsRules::parse("terms = [\"breach\", \"hacked\"]\nmajor_outlets = []")
            .expect("valid");
        assert_eq!(
            search_query("Example Shop", &r),
            "\"Example Shop\" (breach OR hacked)"
        );
        let url = search_url("Example Shop", &r);
        assert!(
            url.starts_with("https://api.gdeltproject.org/api/v2/doc/doc?query=%22Example%20Shop%22%20%28breach%20OR%20hacked%29&mode=artlist&format=json&maxrecords=75"),
            "{url}"
        );
        assert!(
            crate::net::check_url(&url).is_ok(),
            "GDELT is on the allow-list"
        );
    }

    #[test]
    fn gdelt_answers_are_read_or_quoted() {
        let ok = br#"{"articles":[{"url":"https://news.example/a","url_mobile":"","title":"T","seendate":"20251023T101500Z","socialimage":"","domain":"news.example","language":"English","sourcecountry":"United States"}]}"#;
        assert_eq!(parse_articles(ok).expect("json").len(), 1);
        assert!(parse_articles(b"{}").expect("no results").is_empty());
        assert!(parse_articles(b"").expect("empty").is_empty());
        let err =
            parse_articles(b"Please limit requests to one every 5 seconds.").expect_err("text");
        assert!(err.contains("Please limit requests"), "{err}");
    }

    #[test]
    fn days_come_from_either_date_form() {
        assert_eq!(seen_day("20251023T101500Z").as_deref(), Some("2025-10-23"));
        assert_eq!(
            seen_day("2025-10-23T10:15:00Z").as_deref(),
            Some("2025-10-23")
        );
        assert_eq!(seen_day("20251323T101500Z"), None);
        assert_eq!(seen_day("soon"), None);
    }

    #[test]
    fn only_titles_naming_the_site_count_ranked_by_outlet_then_date() {
        let rules = NewsRules::parse("terms = [\"breach\"]\nmajor_outlets = [\"bignews.example\"]")
            .expect("valid");
        let shop = site("Example Shop", "shop.example");
        let raw = vec![
            article(
                "https://small.example/1",
                "Example Shop breach: what we know",
                "20251101T000000Z",
            ),
            article(
                "https://www.bignews.example/2",
                "Hackers hit Example Shop",
                "20251020T000000Z",
            ),
            article(
                "https://blog.shop.example/3",
                "An update from Example Shop on the incident",
                "20251015T000000Z",
            ),
            // Same title again, a page that doesn't name the site, a name
            // inside another word, a bad address, a bad date.
            article(
                "https://other.example/4",
                "Example Shop breach: what we know",
                "20251102T000000Z",
            ),
            article(
                "https://small.example/5",
                "Another shop was breached",
                "20251101T000000Z",
            ),
            article(
                "https://small.example/6",
                "ExampleShopper breach",
                "20251101T000000Z",
            ),
            article(
                "javascript:alert(1)",
                "Example Shop breach",
                "20251101T000000Z",
            ),
            article("https://small.example/7", "Example Shop leak", "never"),
            article(
                "https://small.example/8",
                "Example Shop hacked again",
                "20251103T000000Z",
            ),
        ];
        let kept = rank(raw, &shop, &rules);
        let got: Vec<(&str, u8, &str)> = kept
            .iter()
            .map(|m| (m.outlet.as_str(), m.tier, m.seen_on.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("shop.example", 0, "2025-10-15"),
                ("bignews.example", 1, "2025-10-20"),
                ("small.example", 2, "2025-11-03"),
            ]
        );
        assert_eq!(kept[0].about, "Example Shop");
    }

    #[test]
    fn whole_word_matches_only() {
        assert!(names("Data breach at Example Shop.", "example shop"));
        assert!(names("EXAMPLE SHOP hacked", "Example Shop"));
        assert!(!names("Example Shopping list", "Example Shop"));
        assert!(!names("MyExample Shop", "Example Shop"));
    }
}

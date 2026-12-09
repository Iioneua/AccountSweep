//! Data-driven rules embedded in the binary: the Gmail query pack, sender
//! lists and subject rules (see `crates/core/data/*.toml`).
//!
//! Contributors tune behaviour by editing those TOML files; tests validate them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

const QUERIES_TOML: &str = include_str!("../data/queries.toml");
const SENDERS_TOML: &str = include_str!("../data/senders.toml");
const SUBJECTS_TOML: &str = include_str!("../data/subjects.toml");

/// What an email says about the sender's relationship to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Sign-up, welcome or email verification.
    Welcome,
    /// Password reset or change.
    PasswordReset,
    /// Receipt, invoice or order.
    Receipt,
    /// Subscription, renewal or trial.
    Subscription,
    /// Transactional notification (Gmail's "Updates"): statements, alerts,
    /// activity. Weaker sign of an account.
    Notification,
    /// A notice only account holders get: a new sign-in to the site, or an
    /// update to its terms or privacy policy.
    AccountNotice,
    /// Security alert from an account provider.
    SecurityAlert,
    /// Newsletter or digest.
    Newsletter,
    /// Nothing recognisable.
    Other,
}

impl Category {
    /// All categories.
    pub const ALL: [Category; 9] = [
        Category::Welcome,
        Category::PasswordReset,
        Category::Receipt,
        Category::Subscription,
        Category::Notification,
        Category::AccountNotice,
        Category::SecurityAlert,
        Category::Newsletter,
        Category::Other,
    ];

    /// Stable string form, as stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Welcome => "welcome",
            Category::PasswordReset => "password_reset",
            Category::Receipt => "receipt",
            Category::Subscription => "subscription",
            Category::Notification => "notification",
            Category::AccountNotice => "account_notice",
            Category::SecurityAlert => "security_alert",
            Category::Newsletter => "newsletter",
            Category::Other => "other",
        }
    }

    /// Parse the stored string form.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// Longest `q` of a query as written in `queries.toml`.
pub const MAX_QUERY_LEN: usize = 500;

/// Longest `q` of a query with `exclude_known`, leaving room for exclusions.
pub const MAX_DISCOVERY_BASE_LEN: usize = 300;

/// Longest Gmail query the tool hands out, exclusions included (also the
/// `next.v1` limit). Gmail, through Claude's connector, accepted a
/// 1,299-character query on 2026-12-05. In practice the 2 KB agent output
/// cap keeps discovery queries shorter (about 1,100 characters).
pub const MAX_DISCOVERY_QUERY_LEN: usize = 1300;

/// Longest brand name in the `names` table of `senders.toml`.
pub const MAX_BRAND_NAME_LEN: usize = 60;

/// Most rounds a discovery query may run.
pub const MAX_ROUNDS: u32 = 5;

/// A header field the agent sends only for queries that ask for it.
/// `message_id` and `from` are always sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtraField {
    /// The subject line (needed where the subject carries the information,
    /// e.g. the app name in a security alert).
    Subject,
    /// The date as the connector gives it.
    Date,
}

impl ExtraField {
    /// Field name in the ingest payload.
    pub fn as_str(self) -> &'static str {
        match self {
            ExtraField::Subject => "subject",
            ExtraField::Date => "date",
        }
    }
}

/// One Gmail search the agent runs with its connector.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    /// Stable identifier.
    pub id: String,
    /// Gmail search syntax.
    pub q: String,
    /// Category of every match (refined by the subject when one is sent).
    pub category: Category,
    /// Result cap for this query (1–100).
    pub max_results: u32,
    /// Fields the agent must send besides `message_id` and `from`.
    #[serde(default)]
    pub also_send: Vec<ExtraField>,
    /// Discovery search: runs after all others, one at a time, excluding
    /// sender domains already found.
    #[serde(default)]
    pub exclude_known: bool,
    /// How many times a discovery search may run (each round excludes the
    /// senders found so far).
    #[serde(default = "one")]
    pub rounds: u32,
}

fn one() -> u32 {
    1
}

/// Sender lists.
#[derive(Debug, Clone, Default)]
pub struct Senders {
    /// Personal email providers; mail from these is ignored.
    pub freemail: BTreeSet<String>,
    /// Bulk-email relays; grouped by display name.
    pub relays: BTreeSet<String>,
    /// Newsletter platforms; grouped by display name, platform domain kept.
    pub platforms: BTreeSet<String>,
    /// Platforms whose sender addresses name the publication
    /// (`<publication>@substack.com`); a subset of `platforms`.
    pub named_by_address: BTreeSet<String>,
    /// Sending domain → site domain.
    pub aliases: BTreeMap<String, String>,
    /// Site domain → brand name, for brands a domain doesn't spell
    /// ("GitHub", "Hack The Box").
    pub names: BTreeMap<String, String>,
    /// The provider of the searched mailbox: mail from its own services is
    /// the user's own account, not a sign-up.
    pub mailbox: Option<Mailbox>,
    /// Exact sender address → a service of the site worth its own item.
    pub services: BTreeMap<String, Service>,
}

/// The account whose mailbox is searched (Gmail: the Google account).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
    /// Site domain of the mailbox provider (after aliases).
    pub domain: String,
    /// Name of its item, saying it is the searched account.
    pub site: String,
}

/// A service with its own item, though its sender shares the site's domain
/// (Google One, from `googleone-noreply@google.com`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Exact sender address, lowercase.
    pub address: String,
    /// Item name.
    pub site: String,
    /// Category of all its mail, whatever search found it.
    pub category: Category,
}

impl Mailbox {
    /// Whether the item with this name, domain and provider is the
    /// mailbox's own account (not one of its services, connected apps or
    /// sign-ins).
    pub fn is_item(&self, site: &str, domain: Option<&str>, provider: Option<&str>) -> bool {
        provider.is_none() && domain == Some(self.domain.as_str()) && site == self.site
    }
}

/// A subject phrase list for one category.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryRule {
    /// Category assigned when a phrase matches.
    pub name: Category,
    /// Lowercase phrases.
    pub contains: Vec<String>,
}

/// Kind of item a security alert reveals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    /// An app was given access to the account.
    ThirdPartyApp,
    /// A new sign-in or session.
    SignIn,
}

/// One security-alert subject rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    /// Account provider (`google`, `microsoft`).
    pub provider: String,
    /// Exact sender host the rule applies to.
    pub sender_host: String,
    /// Exact local part (before `@`), for hosts that also send other mail.
    pub sender_local: Option<String>,
    /// What the alert reveals.
    #[serde(rename = "type")]
    pub kind: AlertKind,
    /// Subject ends with this; the text before it is the name.
    pub suffix: Option<String>,
    /// Subject starts with this; the text after it is the name.
    pub prefix: Option<String>,
    /// Subject contains this; no name captured.
    pub contains: Option<String>,
}

/// All embedded rules.
#[derive(Debug, Clone)]
pub struct Rules {
    /// Gmail query pack, in order.
    pub queries: Vec<Query>,
    /// Sender lists.
    pub senders: Senders,
    /// Subject categories, in priority order.
    pub categories: Vec<CategoryRule>,
    /// Security-alert rules, in priority order.
    pub alerts: Vec<AlertRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueriesFile {
    query: Vec<Query>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendersFile {
    freemail: Vec<String>,
    relays: Vec<String>,
    platforms: Vec<String>,
    named_by_address: Vec<String>,
    aliases: BTreeMap<String, String>,
    names: BTreeMap<String, String>,
    #[serde(default)]
    mailbox: Option<Mailbox>,
    #[serde(default)]
    service: Vec<Service>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectsFile {
    category: Vec<CategoryRule>,
    alert: Vec<AlertRule>,
}

fn is_lower_ascii_phrase(s: &str) -> bool {
    !s.is_empty() && s.is_ascii() && s == s.to_ascii_lowercase()
}

/// A domain safe to put into a Gmail query: `[a-z0-9.-]` with a dot.
pub fn is_query_safe_domain(s: &str) -> bool {
    s.contains('.')
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

impl Rules {
    /// Parse and validate rule files. Returns a description of the first problem.
    pub fn parse(queries: &str, senders: &str, subjects: &str) -> Result<Self, String> {
        let q: QueriesFile = toml::from_str(queries).map_err(|e| format!("queries.toml: {e}"))?;
        let s: SendersFile = toml::from_str(senders).map_err(|e| format!("senders.toml: {e}"))?;
        let sub: SubjectsFile =
            toml::from_str(subjects).map_err(|e| format!("subjects.toml: {e}"))?;

        let mut ids = BTreeSet::new();
        for query in &q.query {
            let valid_id = !query.id.is_empty()
                && query.id.len() <= 41
                && query.id.starts_with(|c: char| c.is_ascii_lowercase())
                && query
                    .id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            if !valid_id {
                return Err(format!(
                    "query id '{}' must match [a-z][a-z0-9_]*",
                    query.id
                ));
            }
            if !ids.insert(query.id.clone()) {
                return Err(format!("duplicate query id '{}'", query.id));
            }
            if !(1..=100).contains(&query.max_results) {
                return Err(format!("query '{}': max_results must be 1-100", query.id));
            }
            let max_q = if query.exclude_known {
                MAX_DISCOVERY_BASE_LEN
            } else {
                MAX_QUERY_LEN
            };
            if query.q.trim().is_empty() || query.q.len() > max_q {
                return Err(format!(
                    "query '{}': q must be 1-{max_q} characters",
                    query.id
                ));
            }
            let unique: BTreeSet<_> = query.also_send.iter().collect();
            if unique.len() != query.also_send.len() {
                return Err(format!(
                    "query '{}': also_send lists a field twice",
                    query.id
                ));
            }
            if !(1..=MAX_ROUNDS).contains(&query.rounds) {
                return Err(format!(
                    "query '{}': rounds must be 1-{MAX_ROUNDS}",
                    query.id
                ));
            }
            if query.rounds > 1 && !query.exclude_known {
                return Err(format!(
                    "query '{}': rounds > 1 needs exclude_known (a repeat would return the same mail)",
                    query.id
                ));
            }
        }
        if q.query.is_empty() || q.query.len() > 20 {
            return Err("queries.toml must define 1-20 queries".into());
        }

        for list in [&s.freemail, &s.relays] {
            if let Some(bad) = list.iter().find(|d| !is_lower_ascii_phrase(d)) {
                return Err(format!("senders.toml: '{bad}' must be a lowercase domain"));
            }
        }
        if let Some(bad) = s.platforms.iter().find(|d| !is_query_safe_domain(d)) {
            return Err(format!(
                "senders.toml: platform '{bad}' must be a lowercase domain ([a-z0-9.-])"
            ));
        }
        if let Some(bad) = s.named_by_address.iter().find(|d| !s.platforms.contains(d)) {
            return Err(format!(
                "senders.toml: named_by_address '{bad}' must also be in platforms"
            ));
        }
        for (from, to) in &s.aliases {
            if let Some(bad) = [from, to].into_iter().find(|d| !is_query_safe_domain(d)) {
                return Err(format!(
                    "senders.toml: alias '{bad}' must be a lowercase domain ([a-z0-9.-])"
                ));
            }
        }
        for (domain, name) in &s.names {
            if !is_query_safe_domain(domain) {
                return Err(format!(
                    "senders.toml: name key '{domain}' must be a lowercase domain ([a-z0-9.-])"
                ));
            }
            let len = name.chars().count();
            if name.trim() != name || !(1..=MAX_BRAND_NAME_LEN).contains(&len) {
                return Err(format!(
                    "senders.toml: name for '{domain}' must be 1-{MAX_BRAND_NAME_LEN} characters without surrounding spaces"
                ));
            }
        }
        let item_name_ok = |name: &str| {
            name.trim() == name && (1..=MAX_BRAND_NAME_LEN).contains(&name.chars().count())
        };
        if let Some(m) = &s.mailbox {
            if !is_query_safe_domain(&m.domain) {
                return Err(format!(
                    "senders.toml: mailbox domain '{}' must be a lowercase domain ([a-z0-9.-])",
                    m.domain
                ));
            }
            if !item_name_ok(&m.site) {
                return Err(format!(
                    "senders.toml: mailbox site must be 1-{MAX_BRAND_NAME_LEN} characters without surrounding spaces"
                ));
            }
        }
        let mut services = BTreeMap::new();
        for service in s.service {
            let valid_address = service
                .address
                .split_once('@')
                .is_some_and(|(local, host)| {
                    !local.is_empty()
                        && local.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+-".contains(&b)
                        })
                        && is_query_safe_domain(host)
                });
            if !valid_address {
                return Err(format!(
                    "senders.toml: service address '{}' must be a lowercase email address",
                    service.address
                ));
            }
            if !item_name_ok(&service.site) {
                return Err(format!(
                    "senders.toml: service site for '{}' must be 1-{MAX_BRAND_NAME_LEN} characters without surrounding spaces",
                    service.address
                ));
            }
            if services
                .insert(service.address.clone(), service.clone())
                .is_some()
            {
                return Err(format!(
                    "senders.toml: service address '{}' is listed twice",
                    service.address
                ));
            }
        }
        for rule in &sub.category {
            if let Some(bad) = rule.contains.iter().find(|p| !is_lower_ascii_phrase(p)) {
                return Err(format!(
                    "subjects.toml: phrase '{bad}' must be lowercase ASCII"
                ));
            }
        }
        for rule in &sub.alert {
            let sender_parts = std::iter::once(&rule.sender_host).chain(&rule.sender_local);
            for part in sender_parts {
                if !is_lower_ascii_phrase(part) || part.contains(['@', ' ']) {
                    return Err(format!(
                        "subjects.toml: alert sender '{part}' must be lowercase ASCII without '@' or spaces"
                    ));
                }
            }
            let matchers = [&rule.suffix, &rule.prefix, &rule.contains];
            let set: Vec<&String> = matchers.iter().filter_map(|m| m.as_ref()).collect();
            if set.len() != 1 {
                return Err(format!(
                    "subjects.toml: alert for {} must have exactly one of suffix/prefix/contains",
                    rule.sender_host
                ));
            }
            if !set.iter().all(|p| is_lower_ascii_phrase(p)) {
                return Err("subjects.toml: alert phrases must be lowercase ASCII".into());
            }
        }

        Ok(Rules {
            queries: q.query,
            senders: Senders {
                freemail: s.freemail.into_iter().collect(),
                relays: s.relays.into_iter().collect(),
                platforms: s.platforms.into_iter().collect(),
                named_by_address: s.named_by_address.into_iter().collect(),
                aliases: s.aliases,
                names: s.names,
                mailbox: s.mailbox,
                services,
            },
            categories: sub.category,
            alerts: sub.alert,
        })
    }

    /// Look up a query by id.
    pub fn query(&self, id: &str) -> Option<&Query> {
        self.queries.iter().find(|q| q.id == id)
    }
}

/// The rules embedded in this binary (parsed once).
pub fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        Rules::parse(QUERIES_TOML, SENDERS_TOML, SUBJECTS_TOML)
            .expect("embedded rule files are validated by tests")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_rules_are_valid() {
        let r = Rules::parse(QUERIES_TOML, SENDERS_TOML, SUBJECTS_TOML).expect("valid rules");
        assert!(r.query("signups").is_some());
        assert!(r.senders.freemail.contains("gmail.com"));
        assert!(!r.alerts.is_empty());
    }

    #[test]
    fn category_round_trips() {
        for c in Category::ALL {
            assert_eq!(Category::parse(c.as_str()), Some(c));
        }
        assert_eq!(Category::parse("nope"), None);
    }

    #[test]
    fn platform_search_covers_every_platform() {
        let r = Rules::parse(QUERIES_TOML, SENDERS_TOML, SUBJECTS_TOML).expect("valid rules");
        let q = &r.query("newsletter_platforms").expect("platform search").q;
        for p in &r.senders.platforms {
            assert!(q.contains(p.as_str()), "newsletter_platforms misses {p}");
        }
    }

    #[test]
    fn discovery_settings_are_validated() {
        let query = |extra: &str| {
            format!(
                "[[query]]\nid = \"all\"\nq = \"category:updates\"\ncategory = \"notification\"\nmax_results = 5\n{extra}"
            )
        };
        let parse = |extra: &str| Rules::parse(&query(extra), SENDERS_TOML, SUBJECTS_TOML);
        assert!(parse("exclude_known = true\nrounds = 3").is_ok());
        assert!(parse("rounds = 2").is_err(), "repeats need exclusions");
        assert!(parse("exclude_known = true\nrounds = 0").is_err());
        assert!(parse("exclude_known = true\nrounds = 6").is_err());
        let long = format!(
            "[[query]]\nid = \"all\"\nq = \"{}\"\ncategory = \"newsletter\"\nmax_results = 5\nexclude_known = true",
            "x".repeat(MAX_DISCOVERY_BASE_LEN + 1)
        );
        assert!(
            Rules::parse(&long, SENDERS_TOML, SUBJECTS_TOML).is_err(),
            "discovery q must leave room for exclusions"
        );
    }

    #[test]
    fn query_safe_domains() {
        assert!(is_query_safe_domain("mail.shop.example"));
        assert!(!is_query_safe_domain("shop"));
        assert!(!is_query_safe_domain("shop.example)"));
        assert!(!is_query_safe_domain("Shop.example"));
        assert!(!is_query_safe_domain("-shop.example"));
    }

    #[test]
    fn rejects_alert_with_two_matchers() {
        let subjects = r#"
            category = []
            [[alert]]
            provider = "google"
            sender_host = "accounts.google.com"
            type = "sign_in"
            prefix = "a"
            contains = "b"
        "#;
        assert!(Rules::parse(QUERIES_TOML, SENDERS_TOML, subjects).is_err());
    }

    #[test]
    fn alert_queries_ask_for_subjects() {
        let r = Rules::parse(QUERIES_TOML, SENDERS_TOML, SUBJECTS_TOML).expect("valid rules");
        for q in r
            .queries
            .iter()
            .filter(|q| q.category == Category::SecurityAlert)
        {
            assert!(
                q.also_send.contains(&ExtraField::Subject),
                "{}: alerts are classified by subject",
                q.id
            );
        }
    }

    #[test]
    fn rejects_unknown_or_repeated_extra_fields() {
        let base = r#"
            [[query]]
            id = "all"
            q = "in:anywhere"
            category = "welcome"
            max_results = 5
        "#;
        assert!(
            Rules::parse(
                &format!("{base}also_send = [\"body\"]"),
                SENDERS_TOML,
                SUBJECTS_TOML
            )
            .is_err()
        );
        assert!(
            Rules::parse(
                &format!("{base}also_send = [\"subject\", \"subject\"]"),
                SENDERS_TOML,
                SUBJECTS_TOML
            )
            .is_err()
        );
        assert!(
            Rules::parse(
                &format!("{base}also_send = [\"date\"]"),
                SENDERS_TOML,
                SUBJECTS_TOML
            )
            .is_ok()
        );
    }

    /// Searches that match message text, not a subject or a sender, also
    /// return the providers' own notices (Google's "You shared some Google
    /// Account data" mail says "Sign in with Google"). Without a subject that
    /// mail is skipped, so it would only use up result slots: the search must
    /// leave every alert sender out.
    #[test]
    fn full_text_searches_leave_out_alert_senders() {
        let r = Rules::parse(QUERIES_TOML, SENDERS_TOML, SUBJECTS_TOML).expect("valid rules");
        let alert_senders: BTreeSet<String> = r
            .alerts
            .iter()
            .map(|a| match &a.sender_local {
                Some(local) => format!("{local}@{}", a.sender_host),
                None => a.sender_host.clone(),
            })
            .collect();
        let full_text = r.queries.iter().filter(|q| {
            !q.also_send.contains(&ExtraField::Subject)
                && !["subject:", "from:", "category:"]
                    .iter()
                    .any(|op| q.q.starts_with(op))
        });
        let mut checked = 0;
        for q in full_text {
            checked += 1;
            let (_, excluded) =
                q.q.rsplit_once(" -from:(")
                    .unwrap_or_else(|| panic!("{}: no -from:(…) exclusion", q.id));
            for sender in &alert_senders {
                assert!(
                    excluded.split([' ', ')']).any(|t| t == sender),
                    "{} doesn't leave out {sender}",
                    q.id
                );
            }
        }
        assert!(checked >= 1, "social_signins is a full-text search");
    }

    #[test]
    fn mailbox_and_services_are_validated() {
        let parse = |extra: &str| {
            let senders = format!(
                "freemail = []\nrelays = []\nplatforms = []\nnamed_by_address = []\n[aliases]\n[names]\n{extra}"
            );
            Rules::parse(QUERIES_TOML, &senders, SUBJECTS_TOML)
        };
        let service = |address: &str, site: &str| {
            format!(
                "[[service]]\naddress = \"{address}\"\nsite = \"{site}\"\ncategory = \"subscription\"\n"
            )
        };
        assert!(parse("").is_ok(), "both are optional");
        assert!(
            parse("[mailbox]\ndomain = \"mail.example\"\nsite = \"Mail (this account)\"").is_ok()
        );
        assert!(parse("[mailbox]\ndomain = \"Mail.example\"\nsite = \"Mail\"").is_err());
        assert!(parse("[mailbox]\ndomain = \"mail.example\"\nsite = \"\"").is_err());

        let r = parse(&service("plus-noreply@mail.example", "Mail Plus")).expect("valid");
        assert_eq!(
            r.senders.services["plus-noreply@mail.example"].site,
            "Mail Plus"
        );
        for bad in [
            "mail.example",
            "Plus@mail.example",
            "plus@",
            "pl us@mail.example",
        ] {
            assert!(parse(&service(bad, "Mail Plus")).is_err(), "{bad}");
        }
        assert!(parse(&service("plus@mail.example", " Mail Plus")).is_err());
        let twice = service("plus@mail.example", "A") + &service("plus@mail.example", "B");
        assert!(parse(&twice).is_err());
    }

    #[test]
    fn the_embedded_mailbox_is_gmail_s_google_account() {
        let r = rules();
        let m = r.senders.mailbox.as_ref().expect("mailbox");
        assert_eq!(m.domain, "google.com");
        assert!(m.is_item(&m.site, Some("google.com"), None));
        assert!(!m.is_item("Google One", Some("google.com"), None));
        assert!(!m.is_item(&m.site, Some("google.com"), Some("google")));
        // The services so far are Google's own, each with its own name.
        for (address, service) in &r.senders.services {
            assert!(address.ends_with("@google.com"), "{address}");
            assert_ne!(service.site, m.site);
        }
    }

    #[test]
    fn brand_names_are_validated() {
        let senders = |names: &str| {
            format!(
                "freemail = []\nrelays = []\nplatforms = []\nnamed_by_address = []\n[aliases]\n[names]\n{names}"
            )
        };
        let parse = |names: &str| Rules::parse(QUERIES_TOML, &senders(names), SUBJECTS_TOML);
        assert!(parse("\"shop.example\" = \"Example Shop\"").is_ok());
        assert!(parse("\"Shop.example\" = \"Example Shop\"").is_err());
        assert!(parse("\"shop.example\" = \"\"").is_err());
        assert!(parse("\"shop.example\" = \" Example\"").is_err());
        assert!(parse(&format!("\"shop.example\" = \"{}\"", "x".repeat(61))).is_err());
    }

    #[test]
    fn platforms_named_by_address_must_be_platforms() {
        let parse = |platforms: &str, named: &str| {
            let senders = format!(
                "freemail = []\nrelays = []\nplatforms = [{platforms}]\nnamed_by_address = [{named}]\n[aliases]\n[names]\n"
            );
            Rules::parse(QUERIES_TOML, &senders, SUBJECTS_TOML)
        };
        assert!(parse("\"letters.example\"", "\"letters.example\"").is_ok());
        assert!(parse("\"letters.example\"", "\"other.example\"").is_err());
        assert!(parse("", "\"letters.example\"").is_err());
    }

    #[test]
    fn rejects_out_of_range_max_results() {
        let queries = r#"
            [[query]]
            id = "all"
            q = "in:anywhere"
            category = "welcome"
            max_results = 5000
        "#;
        assert!(Rules::parse(queries, SENDERS_TOML, SUBJECTS_TOML).is_err());
    }
}

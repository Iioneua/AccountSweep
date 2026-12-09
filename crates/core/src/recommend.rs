//! Recommendations: what to do with each item, and why (SPEC §8).
//!
//! A rule table (`crates/core/data/recommendations.toml`) is tried in order
//! and the first rule whose conditions hold gives the item its action, a
//! stable reason code and a prepared reason. This is code, not agent
//! judgment: the agent only relays the reason (`accountsweep explain`).
//! Recommendations are computed when items are read, never stored, because
//! they depend on today's date. The user decides; nothing is done without
//! their approval.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use time::{Date, Month, OffsetDateTime};

use crate::classify::{match_key, site_match_keys};
use crate::model::{Account, AccountType, Breach, BreachMatch};
use crate::rules::rules;

const RECOMMENDATIONS_TOML: &str = include_str!("../data/recommendations.toml");

/// Longest reason text a rule may have, before placeholders are filled.
pub const MAX_SAY_LEN: usize = 400;
/// Longest short reason (for the review list), before placeholders are filled.
pub const MAX_SHORT_LEN: usize = 60;
/// Longest `idle_months` (20 years).
pub const MAX_IDLE_MONTHS: u32 = 240;
const MAX_RULES: usize = 50;
const MAX_CODE_LEN: usize = 40;
const MAX_DATA_CLASS_LEN: usize = 100;
/// Data classes named in a reason before "and N more".
const DATA_CLASSES_SHOWN: usize = 4;
/// What a reason says for a date that isn't known.
const UNKNOWN_DATE: &str = "an unknown date";

/// What AccountSweep suggests doing with an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Nothing to change.
    Keep,
    /// Log out of other sessions (with the advice, e.g. change the password).
    Logout,
    /// Remove a connected app's access at Google or Microsoft.
    Revoke,
    /// The user should look at it and decide (e.g. delete an old account).
    Review,
}

impl Action {
    /// All actions, in the order summaries list them.
    pub const ALL: [Action; 4] = [Action::Logout, Action::Revoke, Action::Review, Action::Keep];

    /// Stable string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Keep => "keep",
            Action::Logout => "logout",
            Action::Revoke => "revoke",
            Action::Review => "review",
        }
    }
}

/// An extra step that comes with a recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Advice {
    /// Change the password there (and wherever it was reused).
    #[serde(rename = "change_password")]
    ChangePassword,
    /// Turn on two-step verification there.
    #[serde(rename = "enable_2fa")]
    Enable2fa,
}

/// When a breach happened compared with the first email from the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreachWhen {
    /// On or after the first email (or the first email's date is unknown).
    AfterFirstSeen,
    /// Before the first email: the account may not have existed yet.
    BeforeFirstSeen,
}

/// One rule of the table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable reason code.
    pub code: String,
    /// Suggested action.
    pub action: Action,
    /// Extra steps.
    #[serde(default)]
    pub advice: Vec<Advice>,
    /// Reason template.
    pub say: String,
    /// Short reason template, for the numbered review list.
    pub short: Option<String>,
    /// Item types it applies to (empty: all).
    #[serde(default)]
    pub types: Vec<AccountType>,
    /// Whether the item names an app or device.
    pub named: Option<bool>,
    /// A known breach matched this way.
    pub breach: Option<BreachMatch>,
    /// A data class that breach exposed.
    pub breach_data: Option<String>,
    /// The breach date compared with the first email.
    pub breach_when: Option<BreachWhen>,
    /// No sign of use in this many months.
    pub idle_months: Option<u32>,
    /// Whether the opt-in news check found recent security news.
    pub news: Option<bool>,
    /// Whether the item is the searched mailbox's own account (Gmail: the
    /// Google account).
    pub mailbox: Option<bool>,
    /// For a named connected app or device: whether its provider's page
    /// listed it at the last read (no match when the page was never read).
    pub listed: Option<bool>,
}

impl Rule {
    fn has_conditions(&self) -> bool {
        !self.types.is_empty()
            || self.named.is_some()
            || self.breach.is_some()
            || self.breach_data.is_some()
            || self.breach_when.is_some()
            || self.idle_months.is_some()
            || self.news.is_some()
            || self.mailbox.is_some()
            || self.listed.is_some()
    }

    /// Whether `{name}` can be filled for every item this rule matches.
    fn can_fill(&self, name: &str) -> bool {
        match name {
            "site" | "first_seen" | "last_seen" => true,
            "label" => self.named == Some(true),
            "provider" => {
                !self.types.is_empty()
                    && self
                        .types
                        .iter()
                        .all(|t| matches!(t, AccountType::ThirdPartyApp | AccountType::SignIn))
            }
            "breach" | "breach_date" | "data" => self.breach.is_some(),
            "months" => self.idle_months.is_some(),
            "news_about" | "news_title" | "news_outlet" | "news_date" => self.news == Some(true),
            _ => false,
        }
    }
}

/// The recommendation for one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Recommendation {
    /// Suggested action.
    pub action: Action,
    /// Reason code of the rule that matched.
    pub code: String,
    /// The reason, ready to show the user.
    pub say: String,
    /// The reason in a few words, for the review list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    /// Extra steps.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<Advice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    rule: Vec<Rule>,
}

/// The placeholder names in a template, or what is wrong with it.
fn placeholders(template: &str) -> Result<Vec<&str>, String> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        if rest[i..].starts_with('}') {
            return Err("has a '}' without '{'".into());
        }
        let after = &rest[i + 1..];
        let end = after
            .find('}')
            .ok_or_else(|| "has a '{' without '}'".to_string())?;
        let name = &after[..end];
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(format!("has an invalid placeholder '{{{name}}}'"));
        }
        names.push(name);
        rest = &after[end + 1..];
    }
    Ok(names)
}

/// The recommendation rules, validated.
#[derive(Debug, Clone)]
pub struct RuleSet {
    /// Rules in the order they are tried.
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// Parse and validate a rule file. Returns a description of the first
    /// problem.
    pub fn parse(toml_text: &str) -> Result<Self, String> {
        let file: RulesFile =
            toml::from_str(toml_text).map_err(|e| format!("recommendations.toml: {e}"))?;
        let rules = file.rule;
        if rules.is_empty() || rules.len() > MAX_RULES {
            return Err(format!(
                "recommendations.toml must define 1-{MAX_RULES} rules"
            ));
        }
        let mut codes = BTreeSet::new();
        for rule in &rules {
            let code = &rule.code;
            let valid_code = (2..=MAX_CODE_LEN).contains(&code.len())
                && code.starts_with(|c: char| c.is_ascii_uppercase())
                && code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !valid_code {
                return Err(format!(
                    "recommendations.toml: code '{code}' must match [A-Z][A-Z0-9_]* (2-{MAX_CODE_LEN} characters)"
                ));
            }
            if !codes.insert(code.clone()) {
                return Err(format!("recommendations.toml: duplicate code '{code}'"));
            }
            let templates = std::iter::once(("say", &rule.say, MAX_SAY_LEN))
                .chain(rule.short.iter().map(|s| ("short", s, MAX_SHORT_LEN)));
            for (field, text, max) in templates {
                let len = text.chars().count();
                if !(1..=max).contains(&len) || text.chars().any(char::is_control) {
                    return Err(format!(
                        "recommendations.toml: {code}: {field} must be 1-{max} characters on one line"
                    ));
                }
                for name in placeholders(text)
                    .map_err(|e| format!("recommendations.toml: {code}: {field} {e}"))?
                {
                    if !rule.can_fill(name) {
                        return Err(format!(
                            "recommendations.toml: {code}: '{{{name}}}' is unknown or needs a condition this rule doesn't have"
                        ));
                    }
                }
            }
            if rule.breach.is_none() && (rule.breach_data.is_some() || rule.breach_when.is_some()) {
                return Err(format!(
                    "recommendations.toml: {code}: breach_data and breach_when need breach"
                ));
            }
            if let Some(data) = &rule.breach_data
                && (data.trim().is_empty() || data.len() > MAX_DATA_CLASS_LEN)
            {
                return Err(format!(
                    "recommendations.toml: {code}: breach_data must be 1-{MAX_DATA_CLASS_LEN} characters"
                ));
            }
            if rule
                .idle_months
                .is_some_and(|m| !(1..=MAX_IDLE_MONTHS).contains(&m))
            {
                return Err(format!(
                    "recommendations.toml: {code}: idle_months must be 1-{MAX_IDLE_MONTHS}"
                ));
            }
            let unique: BTreeSet<_> = rule.advice.iter().collect();
            if unique.len() != rule.advice.len() {
                return Err(format!(
                    "recommendations.toml: {code}: advice lists a step twice"
                ));
            }
        }
        if rules.last().is_some_and(Rule::has_conditions) {
            return Err(
                "recommendations.toml: the last rule must have no conditions, so every item gets one"
                    .into(),
            );
        }
        Ok(RuleSet { rules })
    }

    /// Give every item its recommendation. `accounts` must be all items:
    /// a connected app's use is also read from the site it signs in to.
    pub fn annotate(&self, accounts: &mut [Account], today: Date) {
        let site_activity = site_activity_by_app(accounts);
        for a in accounts.iter_mut() {
            let activity = activity(a, &site_activity);
            a.recommendation = self.recommend(a, activity, today);
        }
    }

    fn recommend(
        &self,
        a: &Account,
        activity: Option<Date>,
        today: Date,
    ) -> Option<Recommendation> {
        self.rules.iter().find_map(|rule| {
            let found = matches(rule, a, activity, today)?;
            Some(Recommendation {
                action: rule.action,
                code: rule.code.clone(),
                say: render(&rule.say, a, found.breach, rule.idle_months),
                short: rule
                    .short
                    .as_ref()
                    .map(|t| render(t, a, found.breach, rule.idle_months)),
                advice: rule.advice.clone(),
            })
        })
    }
}

/// The embedded recommendation rules (parsed once).
pub fn rule_set() -> &'static RuleSet {
    static RULES: OnceLock<RuleSet> = OnceLock::new();
    RULES.get_or_init(|| {
        RuleSet::parse(RECOMMENDATIONS_TOML).expect("embedded rule file is validated by tests")
    })
}

/// Today's date (UTC), the reference for `idle_months`.
pub fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

/// Give every item its recommendation from the embedded rules.
pub fn annotate(accounts: &mut [Account], today: Date) {
    rule_set().annotate(accounts, today);
}

/// Items per suggested action.
pub fn counts(accounts: &[Account]) -> BTreeMap<Action, u32> {
    let mut counts = BTreeMap::new();
    for r in accounts.iter().filter_map(|a| a.recommendation.as_ref()) {
        *counts.entry(r.action).or_insert(0) += 1;
    }
    counts
}

/// What a rule matched on: the breach its placeholders describe.
struct Found<'a> {
    breach: Option<&'a Breach>,
}

fn matches<'a>(
    rule: &Rule,
    a: &'a Account,
    activity: Option<Date>,
    today: Date,
) -> Option<Found<'a>> {
    if !rule.types.is_empty() && !rule.types.contains(&a.kind) {
        return None;
    }
    if rule.named.is_some_and(|named| named != a.label.is_some()) {
        return None;
    }
    if rule.news.is_some_and(|news| news == a.news.is_empty()) {
        return None;
    }
    if rule.mailbox.is_some_and(|mailbox| mailbox != is_mailbox(a)) {
        return None;
    }
    if rule.listed.is_some_and(|listed| a.on_page != Some(listed)) {
        return None;
    }
    if let Some(months) = rule.idle_months {
        let cutoff = months_before(today, months);
        if activity.is_some_and(|d| d >= cutoff) {
            return None;
        }
    }
    let breach = match rule.breach {
        None => None,
        Some(kind) => Some(a.breaches.iter().find(|b| breach_fits(rule, kind, b, a))?),
    };
    Some(Found { breach })
}

/// Whether `a` is the searched mailbox's own account item.
fn is_mailbox(a: &Account) -> bool {
    rules()
        .senders
        .mailbox
        .as_ref()
        .is_some_and(|m| m.is_item(&a.site, a.domain.as_deref(), a.provider.as_deref()))
}

/// Whether one of the item's breaches meets the rule's breach conditions.
fn breach_fits(rule: &Rule, kind: BreachMatch, b: &Breach, a: &Account) -> bool {
    if b.matched_by != Some(kind) {
        return false;
    }
    if let Some(data) = &rule.breach_data
        && !b.data_classes.iter().any(|c| c.eq_ignore_ascii_case(data))
    {
        return false;
    }
    match rule.breach_when {
        None => true,
        Some(when) => {
            let first = a.first_seen.as_deref().and_then(parse_day);
            let before = match (parse_day(&b.breach_date), first) {
                (Some(breach), Some(first)) => breach < first,
                // An unknown first email may be older than the breach.
                (_, None) => false,
                // An unreadable breach date: assume the worst (after).
                (None, Some(_)) => false,
            };
            before == (when == BreachWhen::BeforeFirstSeen)
        }
    }
}

/// Latest email from each site the user signs in to with a connected app:
/// (provider, match key) → last_seen.
fn site_activity_by_app(accounts: &[Account]) -> BTreeMap<(String, String), Date> {
    let mut latest: BTreeMap<(String, String), Date> = BTreeMap::new();
    for a in accounts.iter().filter(|a| a.provider.is_none()) {
        let (Some(provider), Some(last)) = (
            a.signed_in_with.as_ref(),
            a.last_seen.as_deref().and_then(parse_day),
        ) else {
            continue;
        };
        for key in site_match_keys(&a.site, a.domain.as_deref(), rules()) {
            let entry = latest.entry((provider.clone(), key)).or_insert(last);
            *entry = (*entry).max(last);
        }
    }
    latest
}

/// The last sign of use of an item: its last email, and for a connected
/// app also the last email from the site it signs in to.
fn activity(a: &Account, site_activity: &BTreeMap<(String, String), Date>) -> Option<Date> {
    let own = a.last_seen.as_deref().and_then(parse_day);
    let via_site = match (&a.kind, &a.provider, &a.label) {
        (AccountType::ThirdPartyApp, Some(provider), Some(label)) => {
            match_key(label).and_then(|key| site_activity.get(&(provider.clone(), key)).copied())
        }
        _ => None,
    };
    own.max(via_site)
}

/// A stored `YYYY-MM-DD` day.
fn parse_day(s: &str) -> Option<Date> {
    let mut parts = s.splitn(3, '-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()
}

/// The same day `months` calendar months earlier (clamped to the month's
/// last day: 31 March minus one month is 28 or 29 February).
fn months_before(today: Date, months: u32) -> Date {
    let index =
        i64::from(today.year()) * 12 + i64::from(u8::from(today.month())) - 1 - i64::from(months);
    let year = i32::try_from(index.div_euclid(12)).unwrap_or(i32::MIN);
    let month = u8::try_from(index.rem_euclid(12) + 1)
        .ok()
        .and_then(|m| Month::try_from(m).ok())
        .unwrap_or(Month::January);
    let day = today.day().min(month.length(year));
    Date::from_calendar_date(year, month, day).unwrap_or(Date::MIN)
}

fn provider_name(provider: Option<&str>) -> String {
    match provider {
        Some("google") => "Google".into(),
        Some("microsoft") => "Microsoft".into(),
        Some(other) => {
            let mut chars = other.chars();
            chars
                .next()
                .map(|c| c.to_uppercase().chain(chars).collect())
                .unwrap_or_default()
        }
        None => "your provider".into(),
    }
}

/// "email addresses, passwords and usernames". Names written like
/// acronyms ("IP addresses") keep their case.
fn data_text(classes: &[String]) -> String {
    let lower: Vec<String> = classes
        .iter()
        .map(|c| {
            let mut chars = c.chars();
            match (chars.next(), chars.next()) {
                (Some(first), Some(second)) if first.is_uppercase() && second.is_lowercase() => {
                    first.to_lowercase().chain(c.chars().skip(1)).collect()
                }
                _ => c.clone(),
            }
        })
        .collect();
    let (shown, more) = if lower.len() > DATA_CLASSES_SHOWN + 1 {
        (
            &lower[..DATA_CLASSES_SHOWN],
            lower.len() - DATA_CLASSES_SHOWN,
        )
    } else {
        (&lower[..], 0)
    };
    match (shown, more) {
        ([], _) => "data of unknown kinds".into(),
        ([only], 0) => only.clone(),
        (_, 0) => {
            let (last, rest) = shown.split_last().expect("at least two");
            format!("{} and {last}", rest.join(", "))
        }
        (_, more) => format!("{} and {more} more kinds of data", shown.join(", ")),
    }
}

/// Fill a validated template's placeholders.
fn render(template: &str, a: &Account, breach: Option<&Breach>, months: Option<u32>) -> String {
    let mut out = String::with_capacity(template.len() + 40);
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        let value = match &after[..end] {
            "site" => a.site.clone(),
            "first_seen" => a.first_seen.clone().unwrap_or_else(|| UNKNOWN_DATE.into()),
            "last_seen" => a.last_seen.clone().unwrap_or_else(|| UNKNOWN_DATE.into()),
            "label" => a.label.clone().unwrap_or_else(|| a.site.clone()),
            "provider" => provider_name(a.provider.as_deref()),
            "breach" => breach.map(|b| b.title.clone()).unwrap_or_default(),
            "breach_date" => breach.map(|b| b.breach_date.clone()).unwrap_or_default(),
            "data" => breach
                .map(|b| data_text(&b.data_classes))
                .unwrap_or_default(),
            "months" => months.map(|m| m.to_string()).unwrap_or_default(),
            "news_about" => a.news.first().map(|n| n.about.clone()).unwrap_or_default(),
            "news_title" => a.news.first().map(|n| n.title.clone()).unwrap_or_default(),
            "news_outlet" => a.news.first().map(|n| n.outlet.clone()).unwrap_or_default(),
            "news_date" => a
                .news
                .first()
                .map(|n| n.seen_on.clone())
                .unwrap_or_default(),
            _ => String::new(),
        };
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> Date {
        parse_day(s).expect("valid day")
    }

    /// A site item with mail from `first` to `last`.
    fn site(name: &str, domain: &str, kind: AccountType, first: &str, last: &str) -> Account {
        Account {
            id: format!("acc_{name}"),
            site: name.into(),
            domain: Some(domain.into()),
            kind,
            label: None,
            provider: None,
            signed_in_with: None,
            on_page: None,
            confidence: 90,
            first_seen: Some(first.into()),
            last_seen: Some(last.into()),
            evidence: BTreeMap::new(),
            status: "new".into(),
            breaches: Vec::new(),
            news: Vec::new(),
            recommendation: None,
        }
    }

    fn app(label: Option<&str>, provider: &str, last: &str) -> Account {
        Account {
            id: format!("acc_app_{}", label.unwrap_or("none")),
            site: label.unwrap_or("Google connected apps (review)").into(),
            domain: None,
            kind: AccountType::ThirdPartyApp,
            label: label.map(String::from),
            provider: Some(provider.into()),
            signed_in_with: None,
            on_page: None,
            confidence: 85,
            first_seen: Some(last.into()),
            last_seen: Some(last.into()),
            evidence: BTreeMap::new(),
            status: "new".into(),
            breaches: Vec::new(),
            news: Vec::new(),
            recommendation: None,
        }
    }

    fn breach(title: &str, date: &str, classes: &[&str]) -> Breach {
        Breach {
            name: title.replace(' ', ""),
            title: title.into(),
            domain: "shop.example".into(),
            breach_date: date.into(),
            added_date: date.into(),
            pwn_count: 1000,
            data_classes: classes.iter().map(|c| c.to_string()).collect(),
            verified: true,
            matched_by: Some(BreachMatch::Domain),
        }
    }

    const TODAY: &str = "2026-12-08";

    /// Recommend for `items` on [`TODAY`]; returns (id, code) pairs.
    fn codes(mut items: Vec<Account>) -> Vec<(String, String)> {
        annotate(&mut items, day(TODAY));
        items
            .into_iter()
            .map(|a| {
                let r = a.recommendation.expect("every item gets one");
                (a.id, r.code)
            })
            .collect()
    }

    fn code_of(item: Account) -> String {
        codes(vec![item]).remove(0).1
    }

    fn recommendation(item: Account) -> Recommendation {
        let mut items = vec![item];
        annotate(&mut items, day(TODAY));
        items.remove(0).recommendation.expect("every item gets one")
    }

    #[test]
    fn embedded_rules_are_valid() {
        let set = RuleSet::parse(RECOMMENDATIONS_TOML).expect("valid");
        let codes: Vec<&str> = set.rules.iter().map(|r| r.code.as_str()).collect();
        for code in ["BREACH_DOMAIN_PW", "APP_STALE", "DORMANT", "OK"] {
            assert!(codes.contains(&code), "{code}");
        }
        assert_eq!(codes.last(), Some(&"OK"));
    }

    #[test]
    fn password_breach_after_sign_up_means_log_out_and_change_it() {
        let mut shop = site(
            "Shop",
            "shop.example",
            AccountType::Account,
            "2021-03-02",
            "2025-06-01",
        );
        shop.breaches = vec![breach(
            "Example Shop",
            "2025-01-15",
            &["Email addresses", "Passwords", "Usernames"],
        )];
        let r = recommendation(shop);
        assert_eq!(r.code, "BREACH_DOMAIN_PW");
        assert_eq!(r.action, Action::Logout);
        assert_eq!(r.advice, [Advice::ChangePassword, Advice::Enable2fa]);
        assert!(
            r.say.contains("The Example Shop breach (2025-01-15) exposed email addresses, passwords and usernames"),
            "{}",
            r.say
        );
        assert!(r.say.contains("2021-03-02"), "{}", r.say);
    }

    #[test]
    fn password_breach_before_the_first_email_is_only_a_review() {
        let mut shop = site(
            "Shop",
            "shop.example",
            AccountType::Account,
            "2025-06-01",
            "2025-06-01",
        );
        shop.breaches = vec![breach("Example Shop", "2025-01-15", &["Passwords"])];
        let r = recommendation(shop);
        assert_eq!(r.code, "BREACH_DOMAIN_PW_EARLIER");
        assert_eq!(r.action, Action::Review);

        // Same day counts as after; an unknown first email may be older.
        let mut same = site(
            "Shop",
            "shop.example",
            AccountType::Account,
            "2025-01-15",
            "2025-06-01",
        );
        same.breaches = vec![breach("Example Shop", "2025-01-15", &["Passwords"])];
        assert_eq!(code_of(same.clone()), "BREACH_DOMAIN_PW");
        same.first_seen = None;
        assert_eq!(code_of(same), "BREACH_DOMAIN_PW");
    }

    #[test]
    fn a_password_breach_wins_over_an_older_one_without_passwords() {
        let mut shop = site(
            "Shop",
            "shop.example",
            AccountType::Account,
            "2010-01-01",
            "2026-06-01",
        );
        shop.breaches = vec![
            breach("Newer", "2024-01-01", &["Email addresses"]),
            breach("Older", "2015-01-01", &["Email addresses", "Passwords"]),
        ];
        let r = recommendation(shop);
        assert_eq!(r.code, "BREACH_DOMAIN_PW");
        assert!(r.say.contains("The Older breach"), "{}", r.say);
    }

    #[test]
    fn breach_without_passwords_keeps_the_item_and_says_so() {
        let mut stream = site(
            "Stream",
            "stream.example",
            AccountType::Subscription,
            "2025-10-01",
            "2025-11-01",
        );
        stream.breaches = vec![breach(
            "Example Stream",
            "2019-06-01",
            &["Email addresses", "Names"],
        )];
        let r = recommendation(stream);
        assert_eq!(r.code, "BREACH_DOMAIN");
        assert_eq!(r.action, Action::Keep);
        assert!(
            r.say
                .contains("email addresses and names, but no passwords"),
            "{}",
            r.say
        );
    }

    #[test]
    fn email_level_rules_wait_for_email_matches() {
        let mut shop = site(
            "Shop",
            "shop.example",
            AccountType::Account,
            "2021-03-02",
            "2025-06-01",
        );
        let mut b = breach("Example Shop", "2025-01-15", &["Passwords"]);
        b.matched_by = Some(BreachMatch::Email);
        shop.breaches = vec![b];
        assert_eq!(code_of(shop), "BREACH_EMAIL_PW");
    }

    #[test]
    fn idle_apps_are_revoked_unless_their_site_is_in_use() {
        let old = app(Some("Planner"), "google", "2023-05-20");
        let recent = app(Some("Recent"), "google", "2026-01-10");
        let unknown = Account {
            last_seen: None,
            ..app(Some("Undated"), "google", "2020-01-01")
        };
        // Granted long ago, but the user signs in to the site with it and
        // the site emailed this year.
        let notes_app = app(Some("Example Notes"), "google", "2022-03-03");
        let mut notes = site(
            "Example Notes",
            "notes.example",
            AccountType::Account,
            "2019-05-10",
            "2026-08-14",
        );
        notes.signed_in_with = Some("google".into());
        // Same name, other provider: not the site's sign-in.
        let ms_app = app(Some("Example Notes"), "microsoft", "2022-03-03");

        let got = codes(vec![old, recent, unknown, notes_app, notes, ms_app]);
        let got: Vec<&str> = got.iter().map(|(_, c)| c.as_str()).collect();
        assert_eq!(
            got,
            ["APP_STALE", "OK", "APP_STALE", "OK", "OK", "APP_STALE"]
        );

        let r = recommendation(app(Some("Planner"), "google", "2023-05-20"));
        assert_eq!(r.action, Action::Revoke);
        assert!(
            r.say
                .starts_with("Planner can still use part of your Google account"),
            "{}",
            r.say
        );
        assert!(r.say.contains("last 12 months"), "{}", r.say);
    }

    #[test]
    fn alerts_without_a_name_and_sign_ins_are_reviews() {
        let r = recommendation(app(None, "microsoft", "2023-07-07"));
        assert_eq!(r.code, "PROVIDER_ALERTS");
        assert!(
            r.say.starts_with("Microsoft sent security alerts"),
            "{}",
            r.say
        );

        let sign_in = Account {
            kind: AccountType::SignIn,
            site: "Google sign-in: Windows".into(),
            ..app(Some("Windows"), "google", "2025-09-09")
        };
        let r = recommendation(sign_in);
        assert_eq!(r.code, "SIGNIN_ALERT");
        assert_eq!(r.action, Action::Review);
        assert!(
            r.say.contains("(Google sign-in: Windows) on 2025-09-09"),
            "{}",
            r.say
        );
    }

    #[test]
    fn dormant_accounts_are_reviews_newsletters_are_kept() {
        let forum = site(
            "Forum",
            "forum.example",
            AccountType::Account,
            "2016-02-29",
            "2016-02-29",
        );
        let active = site(
            "Bank",
            "bank.example",
            AccountType::Account,
            "2025-08-20",
            "2025-08-20",
        );
        let letter = site(
            "Letters",
            "letters.example",
            AccountType::Newsletter,
            "2016-01-01",
            "2016-01-01",
        );
        // 36 months before 2026-12-08 is 2023-12-08.
        let edge = site(
            "Edge",
            "edge.example",
            AccountType::Subscription,
            "2020-01-01",
            "2023-12-08",
        );
        let past = site(
            "Past",
            "past.example",
            AccountType::Subscription,
            "2020-01-01",
            "2023-12-07",
        );
        let got = codes(vec![forum, active, letter, edge, past]);
        let got: Vec<&str> = got.iter().map(|(_, c)| c.as_str()).collect();
        assert_eq!(got, ["DORMANT", "OK", "OK", "OK", "DORMANT"]);

        let r = recommendation(site(
            "Forum",
            "forum.example",
            AccountType::Account,
            "2016-02-29",
            "2016-02-29",
        ));
        assert!(
            r.say.contains("from 2016-02-29, more than 36 months ago"),
            "{}",
            r.say
        );
    }

    #[test]
    fn months_are_calendar_months() {
        assert_eq!(months_before(day("2026-12-08"), 12), day("2025-12-08"));
        assert_eq!(months_before(day("2026-03-31"), 1), day("2026-02-28"));
        assert_eq!(months_before(day("2028-03-31"), 1), day("2028-02-29"));
        assert_eq!(months_before(day("2026-01-15"), 1), day("2025-12-15"));
        assert_eq!(months_before(day("2026-12-08"), 36), day("2023-12-08"));
        assert_eq!(parse_day("2026-02-30"), None);
        assert_eq!(parse_day("garbage"), None);
    }

    #[test]
    fn data_classes_read_as_a_sentence() {
        let s = |v: &[&str]| data_text(&v.iter().map(|c| c.to_string()).collect::<Vec<_>>());
        assert_eq!(s(&["Passwords"]), "passwords");
        assert_eq!(
            s(&["Email addresses", "IP addresses"]),
            "email addresses and IP addresses"
        );
        assert_eq!(s(&["A1", "Bb", "Cc", "Dd", "Ee"]), "A1, bb, cc, dd and ee");
        assert_eq!(
            s(&["Aa", "Bb", "Cc", "Dd", "Ee", "Ff"]),
            "aa, bb, cc, dd and 2 more kinds of data"
        );
        assert_eq!(s(&[]), "data of unknown kinds");
    }

    #[test]
    fn counts_by_action() {
        let mut items = vec![
            site(
                "Forum",
                "forum.example",
                AccountType::Account,
                "2016-02-29",
                "2016-02-29",
            ),
            site(
                "Bank",
                "bank.example",
                AccountType::Account,
                "2025-08-20",
                "2025-08-20",
            ),
            app(Some("Planner"), "google", "2023-05-20"),
        ];
        annotate(&mut items, day(TODAY));
        let c = counts(&items);
        assert_eq!(c.get(&Action::Review), Some(&1));
        assert_eq!(c.get(&Action::Keep), Some(&1));
        assert_eq!(c.get(&Action::Revoke), Some(&1));
        assert_eq!(c.get(&Action::Logout), None);
    }

    /// A rule file holding `rule` and then the catch-all.
    fn with_rule(rule: &str) -> Result<RuleSet, String> {
        RuleSet::parse(&format!(
            "[[rule]]\n{rule}\n\n[[rule]]\ncode = \"OK\"\naction = \"keep\"\nsay = \"Fine.\"\n"
        ))
    }

    #[test]
    fn rule_files_are_validated() {
        let ok = "code = \"X1\"\naction = \"review\"\nsay = \"Look at {site}.\"";
        assert!(with_rule(ok).is_ok());
        let bad = [
            (
                "lowercase code",
                "code = \"x\"\naction = \"keep\"\nsay = \"a\"",
            ),
            (
                "unknown action",
                "code = \"X1\"\naction = \"delete\"\nsay = \"a\"",
            ),
            (
                "unknown field",
                "code = \"X1\"\naction = \"keep\"\nsay = \"a\"\nwhen = 1",
            ),
            (
                "unknown placeholder",
                "code = \"X1\"\naction = \"keep\"\nsay = \"{nope}\"",
            ),
            (
                "label needs named",
                "code = \"X1\"\naction = \"keep\"\nsay = \"{label}\"",
            ),
            (
                "breach needs breach",
                "code = \"X1\"\naction = \"keep\"\nsay = \"{breach}\"",
            ),
            (
                "months needs idle",
                "code = \"X1\"\naction = \"keep\"\nsay = \"{months}\"",
            ),
            (
                "provider needs alert types",
                "code = \"X1\"\naction = \"keep\"\ntypes = [\"account\", \"sign_in\"]\nsay = \"{provider}\"",
            ),
            (
                "open brace",
                "code = \"X1\"\naction = \"keep\"\nsay = \"{site\"",
            ),
            (
                "stray brace",
                "code = \"X1\"\naction = \"keep\"\nsay = \"site}\"",
            ),
            (
                "breach_data alone",
                "code = \"X1\"\naction = \"keep\"\nbreach_data = \"Passwords\"\nsay = \"a\"",
            ),
            (
                "idle 0",
                "code = \"X1\"\naction = \"keep\"\nidle_months = 0\nsay = \"a\"",
            ),
            (
                "advice twice",
                "code = \"X1\"\naction = \"keep\"\nadvice = [\"enable_2fa\", \"enable_2fa\"]\nsay = \"a\"",
            ),
            ("empty say", "code = \"X1\"\naction = \"keep\"\nsay = \"\""),
            (
                "long short",
                "code = \"X1\"\naction = \"keep\"\nsay = \"a\"\nshort = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
            ),
            (
                "short placeholder",
                "code = \"X1\"\naction = \"keep\"\nsay = \"a\"\nshort = \"{label}\"",
            ),
            (
                "duplicate code",
                "code = \"OK\"\naction = \"keep\"\nsay = \"a\"",
            ),
        ];
        for (why, rule) in bad {
            assert!(with_rule(rule).is_err(), "{why} should be refused");
        }
        let ends_with_condition =
            "[[rule]]\ncode = \"X1\"\naction = \"keep\"\ntypes = [\"account\"]\nsay = \"a\"";
        assert!(RuleSet::parse(ends_with_condition).is_err(), "no catch-all");

        let alert = "code = \"X1\"\naction = \"review\"\ntypes = [\"third_party_app\", \"sign_in\"]\nnamed = true\nsay = \"{provider}: {label}\"";
        assert!(with_rule(alert).is_ok());
    }
}

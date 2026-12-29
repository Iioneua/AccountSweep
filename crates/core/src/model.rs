//! Data model shared by storage, the CLI and agent output.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::recommend::Recommendation;
use crate::rules::Category;

/// What kind of item an account entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    /// An account the user signed up for.
    Account,
    /// A paid subscription or regular purchases.
    Subscription,
    /// An app connected to a Google or Microsoft account.
    ThirdPartyApp,
    /// A sign-in or session reported by a security alert.
    SignIn,
    /// Newsletters or other mail with no sign of an account.
    Newsletter,
}

impl AccountType {
    /// All types, in display order.
    pub const ALL: [AccountType; 5] = [
        AccountType::Account,
        AccountType::Subscription,
        AccountType::ThirdPartyApp,
        AccountType::SignIn,
        AccountType::Newsletter,
    ];

    /// Stable string form.
    pub fn as_str(self) -> &'static str {
        match self {
            AccountType::Account => "account",
            AccountType::Subscription => "subscription",
            AccountType::ThirdPartyApp => "third_party_app",
            AccountType::SignIn => "sign_in",
            AccountType::Newsletter => "newsletter",
        }
    }

    /// Parse the stored string form.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// The type implied by a set of email categories (for site items).
    /// Notifications and account notices suggest an account, but payments
    /// say more: a site with receipts and notifications is a subscription.
    pub fn from_categories<'a>(categories: impl IntoIterator<Item = &'a Category>) -> Self {
        let mut best = AccountType::Newsletter;
        for c in categories {
            match c {
                Category::Welcome | Category::PasswordReset => return AccountType::Account,
                Category::Receipt | Category::Subscription => best = AccountType::Subscription,
                Category::Notification | Category::AccountNotice
                    if best == AccountType::Newsletter =>
                {
                    best = AccountType::Account;
                }
                _ => {}
            }
        }
        best
    }
}

/// Confidence of a connected app the provider names ("You shared some Google
/// Account data with Example"). A site item with such an app is at least as
/// sure: signing in with Google there created the account.
pub const NAMED_APP_CONFIDENCE: u8 = 85;

/// Confidence of a provider alert that names no app ("Security alert").
pub const UNNAMED_ALERT_CONFIDENCE: u8 = 50;

/// Confidence (0–100) that a site item is a real account, from its evidence.
pub fn site_confidence<'a>(categories: impl IntoIterator<Item = &'a Category>) -> u8 {
    let mut weights: Vec<u8> = categories
        .into_iter()
        .map(|c| match c {
            Category::Welcome => 90,
            Category::PasswordReset => 85,
            Category::Receipt => 80,
            Category::Subscription => 75,
            Category::AccountNotice => 75,
            Category::SecurityAlert => 70,
            Category::Notification => 60,
            Category::Other => 40,
            Category::Newsletter => 30,
        })
        .collect();
    weights.sort_unstable_by(|a, b| b.cmp(a));
    match weights.split_first() {
        None => 0,
        Some((top, rest)) => {
            let bonus = u8::try_from(rest.len().min(4) * 5).unwrap_or(20);
            top.saturating_add(bonus).min(99)
        }
    }
}

/// One account, subscription, connected app or sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Account {
    /// Stable id (`acc_` + 12 hex).
    pub id: String,
    /// Display name.
    pub site: String,
    /// Registrable domain, when known.
    pub domain: Option<String>,
    /// Item type.
    #[serde(rename = "type")]
    pub kind: AccountType,
    /// App or device name for connected apps and sign-ins.
    pub label: Option<String>,
    /// Provider (`google`, `microsoft`) for connected apps and sign-ins.
    pub provider: Option<String>,
    /// For a site: the provider the user signed in with there, when a
    /// connected app of the same name was found. The app stays its own item
    /// (its access is revoked at the provider, the account at the site).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_in_with: Option<String>,
    /// For a named connected app or device: whether its provider's page
    /// listed it at the last read of that page (`None`: never read).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_page: Option<bool>,
    /// Confidence 0–100.
    pub confidence: u8,
    /// Earliest evidence date (YYYY-MM-DD).
    pub first_seen: Option<String>,
    /// Latest evidence date (YYYY-MM-DD).
    pub last_seen: Option<String>,
    /// Evidence count per category.
    pub evidence: BTreeMap<String, u32>,
    /// Workflow status.
    pub status: String,
    /// Known breaches of the item's site (Have I Been Pwned, matched by
    /// domain). Empty when none is known or the item has no domain.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub breaches: Vec<Breach>,
    /// Recent security news about the item's site (opt-in news check),
    /// best first. Empty when none was found or the check didn't run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub news: Vec<NewsMention>,
    /// What AccountSweep suggests and why (see `recommend`). Computed when
    /// items are read, not stored: it depends on today's date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<Recommendation>,
}

/// A recent news article about a security incident at a site, from the
/// opt-in news check. Shown as a "news mention": the tool doesn't verify it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewsMention {
    /// The name that was searched for (the site, or its platform).
    pub about: String,
    /// The headline.
    pub title: String,
    /// The article's address.
    pub url: String,
    /// The publishing site (registrable domain).
    pub outlet: String,
    /// When the news index first saw it (YYYY-MM-DD).
    pub seen_on: String,
    /// 0: the site's own domain, 1: a major outlet, 2: other.
    pub tier: u8,
}

/// How a breach was matched to an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreachMatch {
    /// The site's registrable domain is the breached site's (Basic).
    Domain,
    /// The user's email address is in the breach (Advanced, per-email check).
    Email,
}

impl BreachMatch {
    /// Stable string form, as stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            BreachMatch::Domain => "domain",
            BreachMatch::Email => "email",
        }
    }

    /// Parse the stored string form.
    pub fn parse(s: &str) -> Option<Self> {
        [BreachMatch::Domain, BreachMatch::Email]
            .into_iter()
            .find(|m| m.as_str() == s)
    }
}

/// One breach from Have I Been Pwned's public catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Breach {
    /// HIBP's stable name for the breach.
    pub name: String,
    /// Display title.
    pub title: String,
    /// Registrable domain of the breached site (after aliases).
    pub domain: String,
    /// When the breach happened (YYYY-MM-DD).
    pub breach_date: String,
    /// When HIBP added it (YYYY-MM-DD).
    pub added_date: String,
    /// Accounts in the breach.
    pub pwn_count: u64,
    /// Kinds of data exposed ("Email addresses", "Passwords", ...).
    pub data_classes: Vec<String>,
    /// Whether HIBP verified the breach.
    pub verified: bool,
    /// How it was matched to the item; `None` for a catalog entry not yet
    /// matched to anything.
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<BreachMatch>,
}

/// Lowercase hex of SHA-256, truncated to `len` hex characters.
pub fn sha256_hex(input: &str, len: usize) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out.truncate(len);
    out
}

/// Deterministic id so rescans merge instead of duplicating.
pub fn account_id(key: &str) -> String {
    format!("acc_{}", sha256_hex(key, 12))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_prefers_account_evidence() {
        use Category::*;
        assert_eq!(
            AccountType::from_categories(&[Receipt, Welcome]),
            AccountType::Account
        );
        assert_eq!(
            AccountType::from_categories(&[Newsletter, Receipt]),
            AccountType::Subscription
        );
        assert_eq!(
            AccountType::from_categories(&[Newsletter]),
            AccountType::Newsletter
        );
        assert_eq!(
            AccountType::from_categories(&[Newsletter, Notification]),
            AccountType::Account
        );
        assert_eq!(
            AccountType::from_categories(&[Notification, Receipt]),
            AccountType::Subscription
        );
        assert_eq!(
            AccountType::from_categories(&[Receipt, Notification]),
            AccountType::Subscription
        );
        assert_eq!(site_confidence(&[Notification]), 60);
    }

    #[test]
    fn confidence_rewards_more_kinds_of_evidence_and_caps() {
        use Category::*;
        assert_eq!(site_confidence(&[]), 0);
        assert_eq!(site_confidence(&[Welcome]), 90);
        assert_eq!(site_confidence(&[Welcome, Receipt]), 95);
        assert_eq!(
            site_confidence(&[Welcome, Receipt, PasswordReset, Subscription]),
            99
        );
    }

    #[test]
    fn ids_are_stable_and_prefixed() {
        let a = account_id("site|shop.example");
        assert_eq!(a, account_id("site|shop.example"));
        assert_ne!(a, account_id("site|notes.example"));
        assert!(a.starts_with("acc_") && a.len() == 16);
    }
}

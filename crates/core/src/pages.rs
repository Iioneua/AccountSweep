//! The Google and Microsoft account pages the agent reads in the user's
//! browser (`browser_read`): connected apps and signed-in devices (D131).
//!
//! The agent sends only the names it sees, with a status saying whether it
//! could read the page at all. Names are untrusted (an app's developer picks
//! its name), so they are cleaned like the names on action cards before
//! anything stores or shows them. Page items merge with the apps and devices
//! found in Gmail. A read after a revoke checks it (verify-by-diff): the app
//! was listed before, so its absence now means the revoke went through.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::classify::app_site_name;
use crate::error::{Error, Result};
use crate::flow::{self, CONSENT_KEY, ReviewState};
use crate::ingest::MAX_INPUT_BYTES;
use crate::model::{Account, AccountType, account_id};
use crate::output::ErrorCode;
use crate::recipes;
use crate::review::UserAction;
use crate::rules::rules;
use crate::schemas;
use crate::store::{NewPageItem, NewPageRead, Store};

/// The value of `sources` that asks for the pages.
pub const SOURCE: &str = "connected_apps";

/// One account page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PageKind {
    /// Apps and services connected to the Google Account.
    GoogleConnections,
    /// Devices signed in to the Google Account.
    GoogleDevices,
    /// Apps with access to the Microsoft account.
    MicrosoftApps,
    /// Devices of the Microsoft account.
    MicrosoftDevices,
}

impl PageKind {
    /// Every page, in the order they are read.
    pub const ALL: [PageKind; 4] = [
        PageKind::GoogleConnections,
        PageKind::GoogleDevices,
        PageKind::MicrosoftApps,
        PageKind::MicrosoftDevices,
    ];

    /// Stable string form (the ingest kind).
    pub fn as_str(self) -> &'static str {
        match self {
            PageKind::GoogleConnections => "google_connections",
            PageKind::GoogleDevices => "google_devices",
            PageKind::MicrosoftApps => "microsoft_apps",
            PageKind::MicrosoftDevices => "microsoft_devices",
        }
    }

    /// Parse the string form.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The page. The app pages are the ones the revoke cards open.
    pub fn url(self) -> &'static str {
        match self {
            PageKind::GoogleConnections => "https://myaccount.google.com/connections",
            PageKind::GoogleDevices => "https://myaccount.google.com/device-activity",
            PageKind::MicrosoftApps => "https://account.microsoft.com/privacy/app-access",
            PageKind::MicrosoftDevices => "https://account.microsoft.com/devices",
        }
    }

    /// `google` or `microsoft`.
    pub fn provider(self) -> &'static str {
        match self {
            PageKind::GoogleConnections | PageKind::GoogleDevices => "google",
            PageKind::MicrosoftApps | PageKind::MicrosoftDevices => "microsoft",
        }
    }

    /// The kind of item the page lists.
    pub fn item_kind(self) -> AccountType {
        match self {
            PageKind::GoogleConnections | PageKind::MicrosoftApps => AccountType::ThirdPartyApp,
            PageKind::GoogleDevices | PageKind::MicrosoftDevices => AccountType::SignIn,
        }
    }

    /// What the page lists, for the agent.
    pub fn noun(self) -> &'static str {
        match self.item_kind() {
            AccountType::ThirdPartyApp => "apps and services",
            _ => "devices",
        }
    }

    /// The page that lists `item`, if one does: a named app or device of a
    /// provider.
    pub fn of(item: &Account) -> Option<Self> {
        item.label.as_ref()?;
        let provider = item.provider.as_deref()?;
        Self::ALL
            .into_iter()
            .find(|k| k.provider() == provider && k.item_kind() == item.kind)
    }
}

/// Whether the agent could read the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageStatus {
    /// Read: the items are the page's list.
    Read,
    /// The page asked to sign in (the agent never signs in).
    SignIn,
    /// The page showed an account other than the user's.
    DifferentAccount,
    /// The page didn't load or looked nothing like the list.
    Unavailable,
}

impl PageStatus {
    /// Stable string form.
    pub fn as_str(self) -> &'static str {
        match self {
            PageStatus::Read => "read",
            PageStatus::SignIn => "sign_in",
            PageStatus::DifferentAccount => "different_account",
            PageStatus::Unavailable => "unavailable",
        }
    }
}

/// A name from a page as AccountSweep keeps it: cleaned like a card's
/// names, at most 50 characters. `None` if nothing is left.
pub fn clean_name(name: &str) -> Option<String> {
    recipes::short_name(name)
}

/// The key two names of the same provider and kind match on.
fn name_key(name: &str) -> Option<String> {
    clean_name(name).map(|n| n.to_lowercase())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageItems {
    #[allow(dead_code)]
    schema: String,
    kind: String,
    status: PageStatus,
    items: Vec<PageItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageItem {
    name: String,
}

fn validator() -> &'static jsonschema::Validator {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        let doc: serde_json::Value = serde_json::from_str(
            schemas::get("ingest-page-items.v1")
                .expect("schema is registered")
                .json,
        )
        .expect("embedded schema is valid JSON");
        jsonschema::draft202012::new(&doc).expect("embedded schema compiles")
    })
}

/// The tool's check of a revoke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    /// The item checked (not sent: the agent named it).
    #[serde(skip)]
    pub item: String,
    /// Its name, when one read checked several steps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The step's result now: `done_verified`, `failed`, or unchanged
    /// (`done_user_confirmed`) when the page couldn't be read.
    pub result: String,
    /// What it means, for the user.
    pub say: String,
}

/// What a page ingest did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PageReport {
    /// The page (not sent: the agent named it).
    #[serde(skip)]
    pub kind: PageKind,
    /// Whether it was read.
    pub status: PageStatus,
    /// Items the page listed (after cleaning; repeats count once); 0 for
    /// a check after a revoke.
    #[serde(skip_serializing_if = "is_zero")]
    pub listed: u32,
    /// Items new to AccountSweep.
    #[serde(skip_serializing_if = "is_zero")]
    pub new_items: u32,
    /// For a page that couldn't be read: what that means, for the user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub say: Option<String>,
    /// For a check after revokes: one outcome per step checked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub verified: Vec<Verdict>,
}

/// A step whose revoke the page can check: the approval it belongs to.
struct Due {
    item: Account,
    approved_at: String,
}

/// The approved revoke of `item_id` the page `kind` can check now, if
/// there is one: marked done (not verified), the app listed on the page at
/// the last read, and not checked yet for this approval.
fn due(store: &Store, item_id: &str, kind: PageKind, now: OffsetDateTime) -> Result<Option<Due>> {
    let ReviewState::Approved(choices) = flow::review_state(store, now)? else {
        return Ok(None);
    };
    let Some(choice) = choices.iter().find(|c| c.account_id == item_id) else {
        return Ok(None);
    };
    let (Some(approved_at), Some(item)) = (choice.approved_at.clone(), store.account(item_id)?)
    else {
        return Ok(None);
    };
    Ok(
        verification_due(store, &item, &choice.action, &approved_at)?
            .filter(|k| *k == kind)
            .map(|_| Due { item, approved_at }),
    )
}

/// The page to read to check an approved step on `item`, if it can and
/// should be checked now (see [`due`]). `item` must come from the store,
/// so that it knows whether the page listed it.
pub fn verification_due(
    store: &Store,
    item: &Account,
    action: &str,
    approved_at: &str,
) -> Result<Option<PageKind>> {
    if action != UserAction::Revoke.as_str()
        || item.on_page != Some(true)
        || store.answer(flow::BROWSER_SKIPPED_KEY)?.is_some()
        || store.page_checked(&item.id, approved_at)?
    {
        return Ok(None);
    }
    let done = store
        .result_of(&item.id, approved_at)?
        .is_some_and(|(r, _)| r == "done_user_confirmed");
    Ok(PageKind::of(item).filter(|_| done))
}

/// Whether the user chose to have their account pages read.
pub fn chosen(store: &Store) -> Result<bool> {
    Ok(store
        .answer(flow::SOURCES_KEY)?
        .is_some_and(|s| s.split(',').any(|v| v.trim() == SOURCE)))
}

/// Ingest what the agent read on a page. `verify` names the items whose
/// revokes this read checks (from the instruction's `ingest_with`); empty
/// for a discovery read.
pub fn ingest_page(
    store: &Store,
    kind: PageKind,
    input: &str,
    verify: &[String],
    now: OffsetDateTime,
) -> Result<PageReport> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if store.answer(CONSENT_KEY)?.as_deref() != Some("yes") {
        return Err(Error::coded(
            ErrorCode::ConsentRequired,
            "the user has not agreed to Basic mode yet; run `accountsweep next --agent` first",
        ));
    }
    if input.len() > MAX_INPUT_BYTES {
        return Err(Error::coded(
            ErrorCode::InputTooLarge,
            format!("input is larger than {MAX_INPUT_BYTES} bytes"),
        ));
    }
    if verify.is_empty() && !chosen(store)? {
        return Err(Error::coded(
            ErrorCode::ConsentRequired,
            "the user didn't choose to have their account pages read; run `accountsweep next --agent`",
        ));
    }
    let mut checks: Vec<Due> = Vec::with_capacity(verify.len());
    for id in verify {
        let found = due(store, id, kind, now)?.filter(|_| !checks.iter().any(|d| d.item.id == *id));
        checks.push(found.ok_or_else(|| {
            Error::coded(
                ErrorCode::NotApproved,
                format!(
                    "there is no approved revoke of '{id}' to check on this page (or it is named twice); run `accountsweep next --agent`"
                ),
            )
        })?);
    }
    let checking = !checks.is_empty();

    let value: serde_json::Value = serde_json::from_str(input).map_err(|e| {
        Error::coded(
            ErrorCode::InvalidJson,
            format!(
                "input is not valid JSON (line {}, column {})",
                e.line(),
                e.column()
            ),
        )
    })?;
    // Report where the input is wrong, never what it contains.
    let problems: Vec<String> = validator()
        .iter_errors(&value)
        .take(3)
        .map(|e| {
            let at = e.instance_path().to_string();
            format!(
                "at '{}' (rule {})",
                if at.is_empty() { "/" } else { &at },
                e.schema_path()
            )
        })
        .collect();
    if !problems.is_empty() {
        return Err(Error::coded(
            ErrorCode::SchemaViolation,
            format!(
                "input does not match ingest-page-items.v1 (names only; no items unless status is read): {}",
                problems.join("; ")
            ),
        ));
    }
    let page: PageItems = serde_json::from_value(value).map_err(|_| {
        Error::coded(
            ErrorCode::SchemaViolation,
            "input does not match ingest-page-items.v1",
        )
    })?;
    if page.kind != kind.as_str() {
        return Err(Error::coded(
            ErrorCode::SchemaViolation,
            format!(
                "'kind' is '{}' but this is the {} page",
                page.kind,
                kind.as_str()
            ),
        ));
    }

    // The page's names, cleaned, each once.
    let mut seen = BTreeSet::new();
    let names: Vec<String> = page
        .items
        .iter()
        .filter_map(|i| clean_name(&i.name))
        .filter(|n| seen.insert(n.to_lowercase()))
        .collect();
    let known = store.page_candidates(kind.provider(), kind.item_kind())?;
    let provider_name = provider_name(kind);
    let mut items = Vec::new();
    for name in &names {
        let key = name.to_lowercase();
        let existing = known
            .iter()
            .find(|(_, label)| name_key(label).as_deref() == Some(key.as_str()));
        match existing {
            Some((id, _)) => items.push(NewPageItem::Known(id.clone())),
            // A check after a revoke only looks: it adds nothing new.
            None if checking => {}
            None => items.push(NewPageItem::New {
                // The key alerts use, so a later alert naming it merges.
                id: account_id(&format!(
                    "alert|{}|{}|{key}",
                    kind.provider(),
                    kind.item_kind().as_str()
                )),
                site: match kind.item_kind() {
                    AccountType::ThirdPartyApp => app_site_name(name, rules()),
                    _ => format!("{provider_name} sign-in: {name}"),
                },
                label: name.clone(),
                domain: if kind.provider() == "google" {
                    "google.com"
                } else {
                    "microsoft.com"
                },
            }),
        }
    }

    let read_at = timestamp(now);
    let several = checks.len() > 1;
    let verdicts: Vec<Verdict> = checks
        .iter()
        .map(|d| {
            let listed = page.status == PageStatus::Read
                && items
                    .iter()
                    .any(|i| matches!(i, NewPageItem::Known(id) if *id == d.item.id));
            let (result, say) = match page.status {
                PageStatus::Read if listed => (
                    "failed",
                    "Still on the page: access not removed, so marked not done.",
                ),
                PageStatus::Read => (
                    "done_verified",
                    "Gone from the page: access removed (checked).",
                ),
                _ => (
                    "done_user_confirmed",
                    "Couldn't re-read the page: done on your word, not checked.",
                ),
            };
            Verdict {
                item: d.item.id.clone(),
                name: several
                    .then(|| d.item.label.as_deref().and_then(clean_name))
                    .flatten(),
                result: result.into(),
                say: say.into(),
            }
        })
        .collect();
    let read = NewPageRead {
        kind: kind.as_str(),
        status: page.status.as_str(),
        items: if page.status == PageStatus::Read {
            items
        } else {
            Vec::new()
        },
        checks: checks
            .iter()
            .zip(&verdicts)
            .map(|(d, v)| {
                (
                    d.item.id.as_str(),
                    d.approved_at.as_str(),
                    v.result.as_str(),
                )
            })
            .collect(),
        read_at: &read_at,
    };
    let stored = store.record_page_read(&read)?;
    let say = match page.status {
        _ if checking => None,
        PageStatus::Read => None,
        PageStatus::SignIn => Some(format!(
            "{provider_name} {}: not read (the page asked to sign in).",
            kind.noun()
        )),
        PageStatus::DifferentAccount => Some(format!(
            "{provider_name} {}: not read (the page showed another account).",
            kind.noun()
        )),
        PageStatus::Unavailable => Some(format!(
            "{provider_name} {}: not read (the page didn't load).",
            kind.noun()
        )),
    };
    Ok(PageReport {
        kind,
        status: page.status,
        listed: if checking {
            0
        } else {
            u32::try_from(names.len()).unwrap_or(u32::MAX)
        },
        new_items: stored.new_items,
        say,
        verified: verdicts,
    })
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn provider_name(kind: PageKind) -> &'static str {
    if kind.provider() == "google" {
        "Google"
    } else {
        "Microsoft"
    }
}

fn timestamp(now: OffsetDateTime) -> String {
    now.format(&Rfc3339).unwrap_or_default()
}

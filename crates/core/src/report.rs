//! The report: what was found, what the user chose, what was done about it
//! and what to do next, as a web page saved on this computer (`report.html`), Markdown, or JSON
//! (`report.v1`).
//!
//! Everything in it comes from the local database. Site names come from
//! email headers and headlines from news sites, so all of it is escaped: the
//! page has no scripts, loads nothing, and its Content-Security-Policy
//! forbids both.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::flow::{self, ReviewState};
use crate::model::{Account, AccountType, BreachMatch, NewsMention};
use crate::output::ErrorCode;
use crate::recommend::{Action, Advice};
use crate::review::{self, ReviewList, UserAction};
use crate::store::{Store, StoredChoice};
use crate::{Error, Result, hibp, news};

/// The JSON format's schema id.
pub const SCHEMA: &str = "accountsweep.report.v1";

/// Shown at the top of every report (SPEC §11).
pub const DISCLAIMER: &str = "AccountSweep can't make your accounts safe and may fail on some sites. \"No known breach\" only means no public breach is known to the sources checked. Review every action before approving it; you are responsible for the accounts you act on.";

const SAVED_PATH_KEY: &str = "report_path";
const SAVED_AT_KEY: &str = "report_saved_at";

/// Most site names listed in one next step before "and N more".
const MAX_NAMES: usize = 8;

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A web page (the default; saved, never printed in machine modes).
    Html,
    /// Markdown.
    Md,
    /// JSON (`report.v1`).
    Json,
}

impl Format {
    /// Parse `html`, `md` (or `markdown`) or `json`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "html" => Some(Format::Html),
            "md" | "markdown" => Some(Format::Md),
            "json" => Some(Format::Json),
            _ => None,
        }
    }

    /// File extension.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Html => "html",
            Format::Md => "md",
            Format::Json => "json",
        }
    }
}

/// How far a check got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// It ran.
    Done,
    /// The user skipped it (no connector, or the service couldn't be reached).
    Skipped,
    /// The user said no to it.
    Declined,
    /// It hasn't run (yet).
    NotRun,
}

/// What was checked.
#[derive(Debug, Clone, Serialize)]
pub struct Checks {
    /// The Gmail searches.
    pub gmail: CheckStatus,
    /// The breach check (Have I Been Pwned's public catalog).
    pub breaches: BreachCheck,
    /// The opt-in news check (GDELT).
    pub news: NewsCheck,
}

/// The breach check's outcome.
#[derive(Debug, Clone, Serialize)]
pub struct BreachCheck {
    /// Whether it ran.
    pub status: CheckStatus,
    /// Day of the catalog used (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_date: Option<String>,
    /// Sites matched against the catalog.
    pub sites_checked: u32,
    /// Sites with at least one known breach.
    pub sites_breached: u32,
    /// Items whose site is unknown (bulk-sender mail): not checked.
    pub items_not_checked: u32,
}

/// The news check's outcome.
#[derive(Debug, Clone, Serialize)]
pub struct NewsCheck {
    /// Whether it ran.
    pub status: CheckStatus,
    /// Sites searched.
    pub sites_searched: u32,
    /// Sites named in recent security news.
    pub sites_with_news: u32,
    /// Sites that couldn't be searched.
    pub sites_not_searched: u32,
}

/// Item counts.
#[derive(Debug, Clone, Serialize)]
pub struct Counts {
    /// All items.
    pub total: u32,
    /// Items per type (`account`, `third_party_app`, ...).
    pub by_type: BTreeMap<String, u32>,
    /// Items per suggested action (`logout`, `revoke`, `review`, `keep`).
    pub suggested: BTreeMap<String, u32>,
}

/// Where the user's choice stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    /// The user confirmed the steps.
    Approved,
    /// Steps chosen, waiting for the user's yes to the read-back.
    Pending,
    /// The user chose to change nothing.
    NothingToChange,
    /// The user approved steps and some were acted on, but the approval has
    /// since ended (24 hours): what was done stays in the report.
    Expired,
    /// Nothing chosen yet (or the last choice expired unused).
    NotChosen,
}

/// The user's plan.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    /// Where it stands.
    pub status: PlanStatus,
    /// When the user chose or approved it (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    /// Until when the choice is kept (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// The steps, in the order chosen.
    pub steps: Vec<PlanStep>,
}

/// One step of the plan.
#[derive(Debug, Clone, Serialize)]
pub struct PlanStep {
    /// Item id.
    pub id: String,
    /// Item name.
    pub site: String,
    /// What the user chose.
    pub action: UserAction,
    /// The step in words, as in the read-back.
    pub text: String,
    /// What happened to it; none if nothing was recorded yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
}

/// What happened to an approved step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// One of [`crate::recipes::RESULTS`].
    pub result: String,
    /// Why it stopped (one of [`crate::recipes::REASONS`]), if it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The result comes from the tool's own check of the page.
    pub checked_on_page: bool,
    /// When it was recorded (RFC 3339).
    pub at: String,
}

impl Outcome {
    /// The result in words: "done", "couldn't be done (…)", ...
    fn text(&self) -> String {
        let text = match self.result.as_str() {
            "done_verified" => "done, checked on the page",
            "done_user_confirmed" => "done, not checked by AccountSweep",
            "handed_to_user" => "left for you to finish",
            "skipped" => "skipped",
            _ => "couldn't be done",
        };
        match self.why() {
            Some(why) => format!("{text} ({why})"),
            None => text.into(),
        }
    }

    /// Why the step isn't done, if that is known.
    fn why(&self) -> Option<&'static str> {
        if self.result == "failed" && self.checked_on_page {
            return Some("it was still listed when the page was read again");
        }
        self.reason.as_deref().and_then(reason_text)
    }
}

/// A stop reason in words.
fn reason_text(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "sign_in" => "the site asked you to sign in",
        "password" => "the site asked for your password",
        "two_factor" => "the site asked for a verification code",
        "captcha" => "the site asked to prove you're not a robot",
        "payment" => "the site asked for a payment",
        "different_account" => "the site was open on another account",
        "unexpected_warning" => "the site showed an unexpected warning",
        "wrong_page" => "the page wasn't the one expected",
        "button_missing" => "the option wasn't on the page",
        _ => return None,
    })
}

/// One breach of an item's site.
#[derive(Debug, Clone, Serialize)]
pub struct ItemBreach {
    /// Breach title.
    pub title: String,
    /// When it happened (YYYY-MM-DD).
    pub date: String,
    /// Kinds of data exposed.
    pub data_classes: Vec<String>,
    /// Whether HIBP verified it.
    pub verified: bool,
    /// `domain`: the site was breached (this doesn't check whether your
    /// email was in it); `email`: your address is in it.
    #[serde(rename = "match")]
    pub matched_by: BreachMatch,
}

/// One item, with what AccountSweep suggests and what the user chose.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    /// Stable id.
    pub id: String,
    /// Display name.
    pub site: String,
    /// Item type.
    #[serde(rename = "type")]
    pub kind: AccountType,
    /// Registrable domain, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// App or device name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `google` or `microsoft`, for connected apps and sign-ins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Provider the user signs in with at this site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_in_with: Option<String>,
    /// Confidence 0–100.
    pub confidence: u8,
    /// Earliest email (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    /// Latest email (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    /// Suggested action.
    pub suggested: Action,
    /// Reason code of the rule that matched.
    pub reason_code: String,
    /// The reason in words.
    pub reason: String,
    /// Extra steps advised.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<Advice>,
    /// What the user chose, when it's part of the plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chosen: Option<UserAction>,
    /// Known breaches of the site.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub breaches: Vec<ItemBreach>,
    /// Recent security news about the site.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub news: Vec<NewsMention>,
}

/// The whole report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Always [`SCHEMA`].
    pub schema: &'static str,
    /// When it was made (RFC 3339).
    pub generated_at: String,
    /// AccountSweep version.
    pub version: &'static str,
    /// [`DISCLAIMER`].
    pub disclaimer: &'static str,
    /// What was checked.
    pub checks: Checks,
    /// Item counts.
    pub counts: Counts,
    /// The user's plan.
    pub plan: Plan,
    /// What to do next, most important first.
    pub next_steps: Vec<String>,
    /// Every item, most urgent first.
    pub items: Vec<Item>,
    /// Credits for the data sources used.
    pub credits: Vec<&'static str>,
}

fn timestamp(t: OffsetDateTime) -> String {
    t.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn parse_time(t: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(t, &Rfc3339).ok()
}

/// The latest of the choices' times (approved, else selected).
fn decided_at(choices: &[StoredChoice]) -> Option<String> {
    choices
        .iter()
        .map(|c| c.approved_at.as_deref().unwrap_or(&c.selected_at))
        .filter_map(|t| parse_time(t).map(|p| (p, t)))
        .max_by_key(|(p, _)| *p)
        .map(|(_, t)| t.to_string())
}

/// What was recorded for an approved choice (none while it's pending).
fn outcome_of(store: &Store, choice: &StoredChoice) -> Result<Option<Outcome>> {
    let Some(at) = choice.approved_at.as_deref() else {
        return Ok(None);
    };
    let Some(step) = store.step_result(&choice.account_id, at)? else {
        return Ok(None);
    };
    // `mark` can't change a result the page check gave, so a checked step
    // that failed is one the page still listed.
    let checked_on_page = step.result == "done_verified"
        || (step.result == "failed" && store.page_checked(&choice.account_id, at)?);
    Ok(Some(Outcome {
        result: step.result,
        reason: step.reason,
        checked_on_page,
        at: step.marked_at,
    }))
}

fn plan_of(store: &Store, list: &ReviewList, now: OffsetDateTime) -> Result<Plan> {
    let (status, choices, decided) = match flow::review_state(store, now)? {
        ReviewState::Approved(c) => {
            let at = decided_at(&c);
            (PlanStatus::Approved, c, at)
        }
        ReviewState::Pending(c) => {
            let at = decided_at(&c);
            (PlanStatus::Pending, c, at)
        }
        ReviewState::Closed => (
            PlanStatus::NothingToChange,
            Vec::new(),
            flow::review_closed_at(store)?,
        ),
        ReviewState::Open => {
            let old = store.choices("approved")?;
            let mut acted_on = false;
            for c in &old {
                acted_on |= outcome_of(store, c)?.is_some();
            }
            if acted_on {
                let at = decided_at(&old);
                (PlanStatus::Expired, old, at)
            } else {
                (PlanStatus::NotChosen, Vec::new(), None)
            }
        }
    };
    let mut steps = Vec::with_capacity(choices.len());
    for c in &choices {
        let Some(item) = list.items.iter().find(|a| a.id == c.account_id) else {
            continue;
        };
        let Some(action) = UserAction::parse(&c.action) else {
            continue;
        };
        steps.push(PlanStep {
            id: item.id.clone(),
            site: item.site.clone(),
            action,
            text: review::step_text(item, action),
            outcome: outcome_of(store, c)?,
        });
    }
    let valid_until = decided
        .as_deref()
        .and_then(parse_time)
        .map(|t| timestamp(t + review::APPROVAL_MAX_AGE));
    Ok(Plan {
        status,
        decided_at: decided,
        valid_until,
        steps,
    })
}

fn checks_of(store: &Store) -> Result<Checks> {
    let gmail_selected = store
        .answer(flow::SOURCES_KEY)?
        .is_some_and(|s| s.split(',').any(|s| s.trim() == "gmail"));
    let gmail = if store.answer(flow::GMAIL_SKIPPED_KEY)?.is_some() {
        CheckStatus::Skipped
    } else if gmail_selected && flow::pending_queries(store)?.is_empty() {
        CheckStatus::Done
    } else {
        CheckStatus::NotRun
    };

    let counts = store.breach_counts()?;
    let breach_status = if store.answer(flow::BREACHES_SKIPPED_KEY)?.is_some() {
        CheckStatus::Skipped
    } else if store.breaches_checked_at()?.is_some() {
        CheckStatus::Done
    } else {
        CheckStatus::NotRun
    };
    let done = breach_status == CheckStatus::Done;
    let breaches = BreachCheck {
        status: breach_status,
        catalog_date: store
            .catalog_fetched_at()?
            .filter(|_| done)
            .map(|t| t.chars().take(10).collect()),
        sites_checked: if done { counts.checked } else { 0 },
        sites_breached: if done { counts.breached } else { 0 },
        items_not_checked: if done { counts.not_checked } else { 0 },
    };

    let n = news::counts(store)?;
    let news_status = match store.answer(flow::NEWS_KEY)?.as_deref() {
        _ if store.answer(flow::NEWS_SKIPPED_KEY)?.is_some() => CheckStatus::Skipped,
        Some("no") => CheckStatus::Declined,
        Some("yes") if n.searched + n.not_checked > 0 => CheckStatus::Done,
        _ => CheckStatus::NotRun,
    };
    let news = NewsCheck {
        status: news_status,
        sites_searched: n.searched,
        sites_with_news: n.with_news,
        sites_not_searched: n.not_checked,
    };
    Ok(Checks {
        gmail,
        breaches,
        news,
    })
}

fn item_of(a: &Account, chosen: Option<UserAction>) -> Item {
    let (suggested, reason_code, reason, advice) = match &a.recommendation {
        Some(r) => (r.action, r.code.clone(), r.say.clone(), r.advice.clone()),
        None => (Action::Review, String::new(), String::new(), Vec::new()),
    };
    Item {
        id: a.id.clone(),
        site: a.site.clone(),
        kind: a.kind,
        domain: a.domain.clone(),
        label: a.label.clone(),
        provider: a.provider.clone(),
        signed_in_with: a.signed_in_with.clone(),
        confidence: a.confidence,
        first_seen: a.first_seen.clone(),
        last_seen: a.last_seen.clone(),
        suggested,
        reason_code,
        reason,
        advice,
        chosen,
        breaches: a
            .breaches
            .iter()
            .map(|b| ItemBreach {
                title: b.title.clone(),
                date: b.breach_date.clone(),
                data_classes: b.data_classes.clone(),
                verified: b.verified,
                matched_by: b.matched_by.unwrap_or(BreachMatch::Domain),
            })
            .collect(),
        news: a.news.clone(),
    }
}

/// "A", "A and B", "A, B and C", "A, B, … and 4 more".
fn join_names(names: &[&str]) -> String {
    let shown: Vec<&str> = names.iter().take(MAX_NAMES).copied().collect();
    let rest = names.len() - shown.len();
    match (shown.split_last(), rest) {
        (None, _) => String::new(),
        (Some((last, [])), 0) => (*last).to_string(),
        (Some((last, first)), 0) => format!("{} and {last}", first.join(", ")),
        (Some(_), n) => format!("{} and {n} more", shown.join(", ")),
    }
}

/// Sites (once each, most urgent first) of items with `advice`.
fn sites_advised(items: &[Item], advice: Advice) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    items
        .iter()
        .filter(|i| i.advice.contains(&advice))
        .map(|i| i.site.as_str())
        .filter(|s| seen.insert(*s))
        .collect()
}

fn next_steps_of(items: &[Item], plan: &Plan, checks: &Checks) -> Vec<String> {
    let mut steps = Vec::new();
    let passwords = sites_advised(items, Advice::ChangePassword);
    if !passwords.is_empty() {
        steps.push(format!(
            "Change your password at {}, and anywhere else you used the same password.",
            join_names(&passwords)
        ));
    }
    let two_factor = sites_advised(items, Advice::Enable2fa);
    if !two_factor.is_empty() {
        steps.push(format!(
            "Turn on two-step verification at {}.",
            join_names(&two_factor)
        ));
    }
    match plan.status {
        PlanStatus::Approved | PlanStatus::Expired => steps.extend(left_to_do(plan)),
        PlanStatus::Pending => steps.push(
            "Confirm or change your plan: run `accountsweep next` (or ask your AI agent to continue the sweep)."
                .into(),
        ),
        PlanStatus::NotChosen => steps.push(
            "Choose what to do with these items: run `accountsweep next` (or ask your AI agent to continue the sweep)."
                .into(),
        ),
        PlanStatus::NothingToChange => {}
    }
    let reviews = items
        .iter()
        .filter(|i| i.suggested == Action::Review && i.chosen.is_none())
        .count();
    if reviews > 0 {
        steps.push(format!(
            "Look at the {reviews} item{} marked \"review\" and decide whether you still need {}.",
            plural(reviews),
            if reviews == 1 { "it" } else { "them" }
        ));
    }
    match checks.breaches.status {
        CheckStatus::Done if checks.breaches.items_not_checked > 0 => {
            let n = checks.breaches.items_not_checked;
            steps.push(format!(
                "{n} item{} couldn't be checked for breaches (sent through a bulk mailer, so the site is unknown).",
                plural(n as usize)
            ));
        }
        CheckStatus::Skipped | CheckStatus::NotRun => steps.push(
            "The breach check didn't run: run `accountsweep breaches` to check the sites found."
                .into(),
        ),
        _ => {}
    }
    steps
}

/// What an approved plan leaves for the user: steps to finish, steps that
/// couldn't be done, and steps nothing was recorded for.
fn left_to_do(plan: &Plan) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    for (result, head) in [
        ("handed_to_user", "Finish this yourself"),
        ("failed", "This couldn't be done, so try it yourself"),
    ] {
        left.extend(plan.steps.iter().filter_map(|s| {
            let o = s.outcome.as_ref().filter(|o| o.result == result)?;
            let why = o.why().map(|w| format!(" ({w})")).unwrap_or_default();
            Some(format!("{head}: {}{why}.", s.text))
        }));
    }
    let more = left.len().saturating_sub(MAX_NAMES);
    if more > 0 {
        left.truncate(MAX_NAMES);
        left.push(format!(
            "{more} more step{} of your plan {} for you: see your plan above.",
            plural(more),
            if more == 1 { "is left" } else { "are left" }
        ));
    }
    let open = plan.steps.iter().filter(|s| s.outcome.is_none()).count();
    if open > 0 {
        let what = format!(
            "{open} step{} of your plan {} been done yet",
            plural(open),
            if open == 1 { "hasn't" } else { "haven't" }
        );
        left.push(if plan.status == PlanStatus::Expired {
            format!(
                "{what}, and your approval has ended: run `accountsweep next` (or ask your AI agent to continue the sweep) to choose again."
            )
        } else {
            format!(
                "{what}: run `accountsweep next` (or ask your AI agent to continue the sweep)."
            )
        });
    }
    left
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Build the report from what's stored, as of `now`.
pub fn build(store: &Store, now: OffsetDateTime) -> Result<Report> {
    let list = ReviewList::new(store.accounts()?, now.date());
    let plan = plan_of(store, &list, now)?;
    let chosen: BTreeMap<&str, UserAction> = plan
        .steps
        .iter()
        .map(|s| (s.id.as_str(), s.action))
        .collect();
    let items: Vec<Item> = list
        .items
        .iter()
        .map(|a| item_of(a, chosen.get(a.id.as_str()).copied()))
        .collect();
    let checks = checks_of(store)?;
    let summary = store.summary()?;
    let mut suggested = BTreeMap::new();
    for i in &items {
        *suggested
            .entry(i.suggested.as_str().to_string())
            .or_insert(0) += 1;
    }
    let mut credits = Vec::new();
    if checks.breaches.status == CheckStatus::Done {
        credits.push(hibp::ATTRIBUTION);
    }
    if checks.news.status == CheckStatus::Done {
        credits.push(news::ATTRIBUTION);
    }
    let next_steps = next_steps_of(&items, &plan, &checks);
    Ok(Report {
        schema: SCHEMA,
        generated_at: timestamp(now),
        version: env!("CARGO_PKG_VERSION"),
        disclaimer: DISCLAIMER,
        checks,
        counts: Counts {
            total: summary.total,
            by_type: summary.by_type,
            suggested,
        },
        plan,
        next_steps,
        items,
        credits,
    })
}

/// Render `report` in `format`.
pub fn render(report: &Report, format: Format) -> Result<String> {
    Ok(match format {
        Format::Html => html(report),
        Format::Md => markdown(report),
        Format::Json => serde_json::to_string_pretty(report)
            .map_err(|e| Error::coded(ErrorCode::Internal, e.to_string()))?,
    })
}

/// Write `content` to `path` (replacing it), readable by the user only on
/// Unix: written to a temporary file next to it, then renamed.
pub fn save(path: &Path, content: &str) -> Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Where `report` saves by default: `report.<ext>` in the data folder
/// (local, readable by the user only; `purge` deletes it).
pub fn default_path(home: &Path, format: Format) -> PathBuf {
    home.join(format!("report.{}", format.extension()))
}

/// Remember where the last report was saved, for the sweep's summary.
pub fn record_saved(store: &Store, path: &Path, now: OffsetDateTime) -> Result<()> {
    store.set_meta_value(SAVED_PATH_KEY, Some(&path.display().to_string()))?;
    store.set_meta_value(SAVED_AT_KEY, Some(&timestamp(now)))
}

/// Where and when the last report was saved.
pub fn last_saved(store: &Store) -> Result<Option<(String, OffsetDateTime)>> {
    let path = store.meta_value(SAVED_PATH_KEY)?;
    let at = store
        .meta_value(SAVED_AT_KEY)?
        .as_deref()
        .and_then(parse_time);
    Ok(path.zip(at))
}

/// Forget the saved report (e.g. when the choices are reset).
pub fn forget_saved(store: &Store) -> Result<()> {
    store.set_meta_value(SAVED_PATH_KEY, None)?;
    store.set_meta_value(SAVED_AT_KEY, None)
}

// ---------------------------------------------------------------------------
// Words shared by both text formats.

fn type_label(kind: AccountType) -> &'static str {
    match kind {
        AccountType::Account => "account",
        AccountType::Subscription => "subscription",
        AccountType::ThirdPartyApp => "connected app",
        AccountType::SignIn => "sign-in alert",
        AccountType::Newsletter => "newsletter",
    }
}

fn found_line(c: &Counts) -> String {
    let count = |k: &str| c.by_type.get(k).copied().unwrap_or(0);
    let parts: Vec<String> = [
        ("account", "account", "accounts"),
        ("subscription", "subscription", "subscriptions"),
        ("third_party_app", "connected app", "connected apps"),
        ("sign_in", "sign-in alert", "sign-in alerts"),
        (
            "newsletter",
            "newsletter or mailing list",
            "newsletters or mailing lists",
        ),
    ]
    .into_iter()
    .filter_map(|(key, one, many)| match count(key) {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    })
    .collect();
    format!(
        "{} item{} linked to your email: {}.",
        c.total,
        plural(c.total as usize),
        parts.join(", ")
    )
}

fn breach_line(b: &BreachCheck) -> String {
    match b.status {
        CheckStatus::Done => {
            let mut s = format!(
                "{} of the {} sites checked had a known breach (Have I Been Pwned{}).",
                b.sites_breached,
                b.sites_checked,
                b.catalog_date
                    .as_deref()
                    .map(|d| format!(", list from {d}"))
                    .unwrap_or_default()
            );
            if b.items_not_checked > 0 {
                s.push_str(&format!(
                    " {} item{} couldn't be checked (site unknown).",
                    b.items_not_checked,
                    plural(b.items_not_checked as usize)
                ));
            }
            s
        }
        CheckStatus::Skipped => "The breach check was skipped.".into(),
        _ => "The breach check hasn't run.".into(),
    }
}

fn news_line(n: &NewsCheck) -> Option<String> {
    match n.status {
        CheckStatus::Done => {
            let mut s = match n.sites_with_news {
                0 => format!(
                    "No recent security news (last 3 months) names any of the {} sites searched.",
                    n.sites_searched
                ),
                k => format!(
                    "Recent security news names {k} of the {} sites searched.",
                    n.sites_searched
                ),
            };
            if n.sites_not_searched > 0 {
                s.push_str(&format!(" {} couldn't be searched.", n.sites_not_searched));
            }
            Some(s)
        }
        CheckStatus::Skipped => Some("The news check was skipped.".into()),
        CheckStatus::Declined | CheckStatus::NotRun => None,
    }
}

fn suggested_line(c: &Counts) -> String {
    let count = |k: &str| c.suggested.get(k).copied().unwrap_or(0);
    let parts: Vec<String> = [
        ("logout", "log out"),
        ("revoke", "revoke"),
        ("review", "review"),
        ("keep", "keep"),
    ]
    .into_iter()
    .filter_map(|(key, verb)| match count(key) {
        0 => None,
        n => Some(format!("{verb} {n}")),
    })
    .collect();
    format!("Suggested: {}.", parts.join(", "))
}

fn plan_line(plan: &Plan) -> String {
    let day = plan
        .decided_at
        .as_deref()
        .map(|t| t.chars().take(10).collect::<String>())
        .unwrap_or_default();
    match plan.status {
        PlanStatus::Approved => {
            format!("You approved these steps on {day}. {}", progress_text(plan))
        }
        PlanStatus::Expired => format!(
            "You approved these steps on {day}; that approval has ended (it lasts 24 hours). {}",
            progress_text(plan)
        ),
        PlanStatus::Pending => "You chose these steps but haven't confirmed them yet.".into(),
        PlanStatus::NothingToChange => "You chose not to change anything.".into(),
        PlanStatus::NotChosen => "You haven't chosen anything yet.".into(),
    }
}

/// "2 done (1 checked on the page), 1 skipped, 1 not done yet."
fn progress_text(plan: &Plan) -> String {
    let results = plan
        .steps
        .iter()
        .filter_map(|s| s.outcome.as_ref())
        .map(|o| o.result.as_str());
    let mut parts = flow::result_counts(results);
    if parts.is_empty() {
        return "Nothing has been done yet.".into();
    }
    let open = plan.steps.iter().filter(|s| s.outcome.is_none()).count();
    if open > 0 {
        parts.push(format!("{open} not done yet"));
    }
    format!("So far: {}.", parts.join(", "))
}

/// A step's result in words, for the plan list.
fn outcome_text(step: &PlanStep, plan: &Plan) -> Option<String> {
    match &step.outcome {
        Some(o) => Some(o.text()),
        None if matches!(plan.status, PlanStatus::Approved | PlanStatus::Expired) => {
            Some("not done yet".into())
        }
        None => None,
    }
}

/// "revoke. Result: done, checked on the page" (just the choice before any result).
fn chosen_text(item: &Item, action: UserAction, plan: &Plan) -> String {
    let choice = choice_text(action);
    let outcome = plan
        .steps
        .iter()
        .find(|s| s.id == item.id)
        .and_then(|s| s.outcome.as_ref());
    match outcome {
        Some(o) => format!("{choice}. Result: {}", o.text()),
        None => choice.into(),
    }
}

fn group_title(action: Action) -> &'static str {
    match action {
        Action::Logout => "Suggested: log out",
        Action::Revoke => "Suggested: revoke access",
        Action::Review => "Suggested: review",
        Action::Keep => "Suggested: keep",
    }
}

fn seen_text(i: &Item) -> String {
    match (i.first_seen.as_deref(), i.last_seen.as_deref()) {
        (Some(a), Some(b)) if a == b => a.to_string(),
        (Some(a), Some(b)) => format!("{a} to {b}"),
        (Some(a), None) | (None, Some(a)) => a.to_string(),
        (None, None) => "-".into(),
    }
}

fn breach_text(b: &ItemBreach) -> String {
    let kind = match b.matched_by {
        BreachMatch::Domain => {
            "the site was breached; this doesn't check whether your email was in it"
        }
        BreachMatch::Email => "your email address is in it",
    };
    let mut s = format!("{} ({}): {}", b.title, b.date, b.data_classes.join(", "));
    if !b.verified {
        s.push_str(" (unverified)");
    }
    s.push_str(&format!(". Match: {kind}."));
    s
}

fn choice_text(action: UserAction) -> &'static str {
    match action {
        UserAction::Keep => "keep",
        UserAction::Logout => "log out",
        UserAction::Revoke => "revoke",
        UserAction::Delete => "delete (you finish it)",
    }
}

fn day_of(t: &str) -> String {
    t.chars().take(10).collect()
}

// ---------------------------------------------------------------------------
// HTML

/// Escape text for HTML element content and quoted attribute values.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A link target that is safe to put in a page: http(s) only.
fn safe_url(url: &str) -> Option<&str> {
    let lower = url.to_ascii_lowercase();
    let ok = (lower.starts_with("https://") || lower.starts_with("http://"))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(url)
}

const STYLE: &str = "
:root { color-scheme: light dark; --fg: #1d1d1f; --muted: #5f6368; --bg: #ffffff; --card: #f6f7f9; --line: #dde1e6; --warn: #8a4b00; --warn-bg: #fff4e0; --accent: #0b57d0; }
@media (prefers-color-scheme: dark) { :root { --fg: #e8eaed; --muted: #a8adb4; --bg: #16181b; --card: #202327; --line: #34383d; --warn: #ffcc80; --warn-bg: #3a2a10; --accent: #8ab4f8; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.5 system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; }
main { max-width: 980px; margin: 0 auto; padding: 32px 20px 48px; }
h1 { font-size: 1.8rem; margin: 0 0 4px; }
h2 { font-size: 1.25rem; margin: 36px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
h3 { font-size: 1.05rem; margin: 24px 0 8px; }
.meta, .muted { color: var(--muted); font-size: 0.9rem; }
.disclaimer { background: var(--warn-bg); color: var(--warn); border-radius: 8px; padding: 12px 16px; margin: 20px 0; font-size: 0.95rem; }
.glance { display: grid; gap: 8px; padding: 0; margin: 0; list-style: none; }
.glance li { background: var(--card); border-radius: 8px; padding: 10px 14px; }
ol.plan li, ul.steps li { margin: 4px 0; }
table { width: 100%; border-collapse: collapse; font-size: 0.93rem; table-layout: fixed; }
col.c-name { width: 22%; } col.c-type { width: 15%; } col.c-seen { width: 13em; }
td { overflow-wrap: break-word; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }
th { color: var(--muted); font-weight: 600; font-size: 0.85rem; }
td.site { font-weight: 600; min-width: 9em; }
td.seen { white-space: nowrap; color: var(--muted); }
.detail { margin: 6px 0 0; padding-left: 18px; color: var(--muted); }
.chosen { display: inline-block; margin-top: 6px; padding: 1px 8px; border-radius: 10px; background: var(--accent); color: var(--bg); font-size: 0.8rem; font-weight: 600; }
a { color: var(--accent); }
footer { margin-top: 40px; color: var(--muted); font-size: 0.85rem; }
@media print { body { font-size: 11pt; } main { max-width: none; padding: 0; } .chosen { border: 1px solid #000; color: #000; background: none; } }
";

fn html(r: &Report) -> String {
    let e = escape_html;
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    s.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    s.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n");
    s.push_str("<meta name=\"referrer\" content=\"no-referrer\">\n");
    s.push_str(&format!(
        "<title>AccountSweep report, {}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n",
        e(&day_of(&r.generated_at))
    ));

    s.push_str("<header>\n<h1>AccountSweep report</h1>\n");
    s.push_str(&format!(
        "<p class=\"meta\">Made {} UTC by AccountSweep {}. This file stays on this computer and holds your account list: keep it private.</p>\n</header>\n",
        e(&r.generated_at.replace('T', " ").trim_end_matches('Z').chars().take(16).collect::<String>()),
        e(r.version)
    ));
    s.push_str(&format!(
        "<p class=\"disclaimer\">{}</p>\n",
        e(r.disclaimer)
    ));

    s.push_str("<section>\n<h2>At a glance</h2>\n<ul class=\"glance\">\n");
    let mut glance = vec![found_line(&r.counts), breach_line(&r.checks.breaches)];
    glance.extend(news_line(&r.checks.news));
    glance.push(suggested_line(&r.counts));
    for line in &glance {
        s.push_str(&format!("<li>{}</li>\n", e(line)));
    }
    s.push_str("</ul>\n</section>\n");

    s.push_str(&format!(
        "<section>\n<h2>Your plan</h2>\n<p>{}</p>\n",
        e(&plan_line(&r.plan))
    ));
    if !r.plan.steps.is_empty() {
        s.push_str("<ol class=\"plan\">\n");
        for step in &r.plan.steps {
            let outcome = outcome_text(step, &r.plan)
                .map(|o| format!("<div class=\"muted\">Result: {}</div>", e(&o)))
                .unwrap_or_default();
            s.push_str(&format!(
                "<li>{}{outcome}</li>\n",
                e(&capitalize(&step.text))
            ));
        }
        s.push_str("</ol>\n");
    }
    s.push_str("</section>\n");

    if !r.next_steps.is_empty() {
        s.push_str("<section>\n<h2>Next steps</h2>\n<ul class=\"steps\">\n");
        for step in &r.next_steps {
            s.push_str(&format!("<li>{}</li>\n", code_spans(&e(step))));
        }
        s.push_str("</ul>\n</section>\n");
    }

    s.push_str("<section>\n<h2>Everything found</h2>\n");
    for action in [Action::Logout, Action::Revoke, Action::Review, Action::Keep] {
        let group: Vec<&Item> = r.items.iter().filter(|i| i.suggested == action).collect();
        if group.is_empty() {
            continue;
        }
        s.push_str(&format!(
            "<h3>{} ({})</h3>\n<table>\n<colgroup><col class=\"c-name\"><col class=\"c-type\"><col class=\"c-seen\"><col></colgroup>\n<thead><tr><th>Name</th><th>Type</th><th>Emails</th><th>Why</th></tr></thead>\n<tbody>\n",
            e(group_title(action)),
            group.len()
        ));
        for i in group {
            s.push_str(&html_row(i, &r.plan));
        }
        s.push_str("</tbody>\n</table>\n");
    }
    s.push_str("</section>\n");

    s.push_str("<footer>\n");
    for credit in &r.credits {
        s.push_str(&format!("<p>{}</p>\n", e(credit)));
    }
    if r.checks.news.status == CheckStatus::Done {
        s.push_str("<p>News mentions are headlines found by a search: AccountSweep doesn't check them.</p>\n");
    }
    s.push_str("<p>Delete this file when you no longer need it; <code>accountsweep purge</code> deletes it with the rest of your data if it's in the data folder.</p>\n");
    s.push_str("</footer>\n</main>\n</body>\n</html>\n");
    s
}

/// Turn `command` spans of already-escaped text into `<code>` elements.
fn code_spans(escaped: &str) -> String {
    let parts: Vec<&str> = escaped.split('`').collect();
    if parts.len().is_multiple_of(2) {
        // An odd number of backticks: leave the text as it is.
        return escaped.to_string();
    }
    parts
        .iter()
        .enumerate()
        .map(|(n, part)| {
            if n % 2 == 1 {
                format!("<code>{part}</code>")
            } else {
                (*part).to_string()
            }
        })
        .collect()
}

/// What to show under an item's name: its domain, or for a connected app
/// or sign-in the account it belongs to (its domain is the provider's).
fn where_text(i: &Item) -> Option<String> {
    match &i.provider {
        Some(p) => Some(format!("your {} account", provider_name(p))),
        None => i.domain.clone(),
    }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn html_row(i: &Item, plan: &Plan) -> String {
    let e = escape_html;
    let mut name = e(&i.site);
    if let Some(w) = where_text(i) {
        name.push_str(&format!("<div class=\"muted\">{}</div>", e(&w)));
    }
    let mut kind = type_label(i.kind).to_string();
    if let Some(label) = i.label.as_deref().filter(|l| *l != i.site) {
        kind.push_str(&format!(": {label}"));
    }
    if let Some(p) = &i.signed_in_with {
        kind.push_str(&format!(" (signed in with {})", provider_name(p)));
    }
    let mut why = e(&i.reason);
    let mut details: Vec<String> = i
        .breaches
        .iter()
        .map(|b| format!("Breach: {}", e(&breach_text(b))))
        .collect();
    details.extend(i.news.iter().map(|n| {
        let title = match safe_url(&n.url) {
            Some(url) => format!(
                "<a href=\"{}\" rel=\"noopener noreferrer\" referrerpolicy=\"no-referrer\">{}</a>",
                e(url),
                e(&n.title)
            ),
            None => e(&n.title),
        };
        format!(
            "News mention: {title} ({}, {})",
            e(&n.outlet),
            e(&n.seen_on)
        )
    }));
    if !details.is_empty() {
        why.push_str("<ul class=\"detail\">");
        for d in details {
            why.push_str(&format!("<li>{d}</li>"));
        }
        why.push_str("</ul>");
    }
    if let Some(c) = i.chosen {
        why.push_str(&format!(
            "<div><span class=\"chosen\">Your choice: {}</span></div>",
            e(&chosen_text(i, c, plan))
        ));
    }
    format!(
        "<tr><td class=\"site\">{name}</td><td>{}</td><td class=\"seen\">{}</td><td>{why}</td></tr>\n",
        e(&kind),
        e(&seen_text(i))
    )
}

fn provider_name(p: &str) -> &'static str {
    match p {
        "microsoft" => "Microsoft",
        _ => "Google",
    }
}

// ---------------------------------------------------------------------------
// Markdown

/// Escape text so Markdown shows it as written (no links, emphasis, HTML
/// or table breaks), on one line. Text never starts a line here (it
/// always follows "- ", "| " or "1. "), so list and heading markers stay.
pub fn escape_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '<' | '>' | '~' | '&' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn markdown(r: &Report) -> String {
    let m = escape_md;
    let mut s = String::new();
    s.push_str(&format!(
        "# AccountSweep report, {}\n\n",
        m(&day_of(&r.generated_at))
    ));
    s.push_str(&format!(
        "Made {} by AccountSweep {}. This file holds your account list: keep it private.\n\n",
        m(&r.generated_at),
        m(r.version)
    ));
    s.push_str(&format!("> {}\n\n", m(r.disclaimer)));

    s.push_str("## At a glance\n\n");
    s.push_str(&format!("- {}\n", m(&found_line(&r.counts))));
    s.push_str(&format!("- {}\n", m(&breach_line(&r.checks.breaches))));
    if let Some(line) = news_line(&r.checks.news) {
        s.push_str(&format!("- {}\n", m(&line)));
    }
    s.push_str(&format!("- {}\n\n", m(&suggested_line(&r.counts))));

    s.push_str(&format!("## Your plan\n\n{}\n\n", m(&plan_line(&r.plan))));
    for (n, step) in r.plan.steps.iter().enumerate() {
        let outcome = outcome_text(step, &r.plan)
            .map(|o| format!(": **{}**", m(&o)))
            .unwrap_or_default();
        s.push_str(&format!(
            "{}. {}{outcome}\n",
            n + 1,
            m(&capitalize(&step.text))
        ));
    }
    if !r.plan.steps.is_empty() {
        s.push('\n');
    }

    if !r.next_steps.is_empty() {
        s.push_str("## Next steps\n\n");
        for step in &r.next_steps {
            s.push_str(&format!("- {}\n", m(step)));
        }
        s.push('\n');
    }

    s.push_str("## Everything found\n");
    for action in [Action::Logout, Action::Revoke, Action::Review, Action::Keep] {
        let group: Vec<&Item> = r.items.iter().filter(|i| i.suggested == action).collect();
        if group.is_empty() {
            continue;
        }
        s.push_str(&format!(
            "\n### {} ({})\n\n| Name | Type | Emails | Why |\n|---|---|---|---|\n",
            m(group_title(action)),
            group.len()
        ));
        for i in group {
            let mut name = m(&i.site);
            if let Some(w) = where_text(i) {
                name.push_str(&format!(" ({})", m(&w)));
            }
            let mut why = m(&i.reason);
            for b in &i.breaches {
                why.push_str(&format!("<br>Breach: {}", m(&breach_text(b))));
            }
            for n in &i.news {
                let title = match safe_url(&n.url).filter(|u| !u.contains(['<', '>'])) {
                    Some(url) => format!("[{}](<{url}>)", m(&n.title)),
                    None => m(&n.title),
                };
                why.push_str(&format!(
                    "<br>News mention: {title} ({}, {})",
                    m(&n.outlet),
                    m(&n.seen_on)
                ));
            }
            if let Some(c) = i.chosen {
                why.push_str(&format!(
                    "<br>**Your choice: {}**",
                    m(&chosen_text(i, c, &r.plan))
                ));
            }
            s.push_str(&format!(
                "| {name} | {} | {} | {why} |\n",
                m(type_label(i.kind)),
                m(&seen_text(i))
            ));
        }
    }
    s.push('\n');
    for credit in &r.credits {
        s.push_str(&format!("{}\n\n", m(credit)));
    }
    if r.checks.news.status == CheckStatus::Done {
        s.push_str(
            "News mentions are headlines found by a search: AccountSweep doesn't check them.\n\n",
        );
    }
    s.push_str("Delete this file when you no longer need it.\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipes;

    #[test]
    fn html_escaping_covers_markup_and_quotes() {
        assert_eq!(
            escape_html("<script>\"a\" & 'b'</script>"),
            "&lt;script&gt;&quot;a&quot; &amp; &#39;b&#39;&lt;/script&gt;"
        );
        assert_eq!(escape_html("line\nbreak"), "line break");
    }

    #[test]
    fn markdown_escaping_stops_links_and_table_breaks() {
        assert_eq!(
            escape_md("[x](https://evil.example) | *y* <b>"),
            "\\[x\\](https://evil.example) \\| \\*y\\* \\<b\\>"
        );
    }

    #[test]
    fn commands_become_code_only_in_pairs() {
        assert_eq!(
            code_spans("run `accountsweep next` now"),
            "run <code>accountsweep next</code> now"
        );
        assert_eq!(code_spans("one ` tick"), "one ` tick");
    }

    #[test]
    fn only_web_links_are_kept() {
        assert_eq!(
            safe_url("https://news.example/a"),
            Some("https://news.example/a")
        );
        assert_eq!(safe_url("javascript:alert(1)"), None);
        assert_eq!(safe_url("https://news.example/a b"), None);
        assert_eq!(safe_url("data:text/html,hi"), None);
    }

    #[test]
    fn names_are_joined_in_plain_english() {
        assert_eq!(join_names(&["A"]), "A");
        assert_eq!(join_names(&["A", "B"]), "A and B");
        assert_eq!(join_names(&["A", "B", "C"]), "A, B and C");
        let many: Vec<String> = (1..=10).map(|n| format!("S{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            join_names(&many),
            "S1, S2, S3, S4, S5, S6, S7, S8 and 2 more"
        );
    }

    #[test]
    fn every_stop_reason_and_result_has_words() {
        for reason in recipes::REASONS {
            assert!(reason_text(reason).is_some(), "{reason}");
        }
        let texts: BTreeSet<String> = recipes::RESULTS
            .iter()
            .map(|r| {
                Outcome {
                    result: (*r).into(),
                    reason: None,
                    checked_on_page: false,
                    at: String::new(),
                }
                .text()
            })
            .collect();
        assert_eq!(texts.len(), recipes::RESULTS.len(), "{texts:?}");
    }

    #[test]
    fn formats_parse() {
        assert_eq!(Format::parse("HTML"), Some(Format::Html));
        assert_eq!(Format::parse("markdown"), Some(Format::Md));
        assert_eq!(Format::parse("json"), Some(Format::Json));
        assert_eq!(Format::parse("table"), None);
    }
}

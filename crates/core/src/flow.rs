//! The workflow state machine behind `accountsweep next`.
//!
//! The tool, not the agent, decides what happens next. `next` is read-only: it
//! looks at what is stored and returns exactly one instruction (`next.v1`).
//! Answers, ingests and skips are what move the sweep forward.
//!
//! So far: consent → sources → Gmail discovery (the agent's connector, or
//! the tool's own connection) → account pages (connected
//! apps and devices, read in the browser) → breach check → review (numbered
//! list with suggestions) → approval (read-back + yes) → act (one card per
//! approved step, each answered with `mark`; a revoke the page can show is
//! checked by reading it again) → report → summary.

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::{Event, NewEntry};
use crate::error::{Error, Result};
use crate::gmail_auth::{self, Connection};
use crate::gmail_scan;
use crate::model::{Account, AccountType};
use crate::news;
use crate::output::{AGENT_OUTPUT_LIMIT, ErrorCode};
use crate::pages::{self, PageKind};
use crate::recipes::{self, Card};
use crate::report;
use crate::review::{
    self, APPROVAL_MAX_AGE, MAX_PAGE_ITEMS, Reply, ReviewList, UserAction, read_back, reply_help,
};
use crate::rules::{
    Category, ExtraField, MAX_DISCOVERY_QUERY_LEN, Query, is_query_safe_domain, rules,
};
use crate::store::{BreachCounts, Store, StoredChoice, Summary};

/// Answer key for the Basic-mode consent.
pub const CONSENT_KEY: &str = "consent";
/// Answer key for the consent of users whose Gmail the tool reads itself:
/// the agent sees the results, not the emails.
pub const CONSENT_LIST_KEY: &str = "consent_list";
/// Answer key for the chosen sources.
pub const SOURCES_KEY: &str = "sources";
/// Answer key recorded when the user or agent skips Gmail.
pub const GMAIL_SKIPPED_KEY: &str = "gmail_skipped";
/// Answer key recorded when the user skips the breach check.
pub const BREACHES_SKIPPED_KEY: &str = "breaches_skipped";
/// Answer key recorded when the agent has no browser tools (D123): every
/// approved step becomes one the user does, guided.
pub const BROWSER_SKIPPED_KEY: &str = "browser_skipped";
/// Key of a guided step's question (answered with `accountsweep mark`).
pub const ACT_KEY: &str = "act";
/// Answer key: carry on with steps that stopped for the user (they signed
/// in, typed a code), or leave them for later.
pub const RESUME_KEY: &str = "resume";
/// Answer key for the opt-in news check (yes/no). The sweep doesn't ask
/// it (D119): the user answers it to run `accountsweep news`.
pub const NEWS_KEY: &str = "news";
/// Answer key that older versions recorded when the user skipped the news
/// check. Still read, never written.
pub const NEWS_SKIPPED_KEY: &str = "news_skipped";
/// Question key of the review list (answered with `accountsweep approve`).
pub const REVIEW_KEY: &str = "review";
/// Answer key for the user's yes or no to the read-back.
pub const APPROVE_CONFIRM_KEY: &str = "approve_confirm";

/// `meta` key: first item (0-based) of the review page to show.
const REVIEW_OFFSET: &str = "review_offset";
/// `meta` key: when the user chose to change nothing (RFC 3339).
const REVIEW_CLOSED_AT: &str = "review_closed_at";

/// Longest `say` text (`next.v1`), in characters.
pub const MAX_SAY_CHARS: usize = 1500;

/// Value of the `schema` field in every instruction.
pub const NEXT_SCHEMA: &str = "accountsweep.next.v1";

/// Fields the agent may pass on from Gmail. Nothing else.
pub const GMAIL_FIELDS: [&str; 4] = ["message_id", "from", "subject", "date"];

/// The consent text shown before anything is read.
pub const CONSENT_TEXT: &str = "Before I start: in Basic mode I (your AI agent) will search your Gmail and read the sender, subject and date of matching emails (sign-ups, receipts, password resets, security alerts, notifications and newsletters). That information passes through your AI provider. The AccountSweep tool runs on this computer, stores only a summary locally, and never sends your data to its authors. Do you agree?";

/// The consent text when the tool reads Gmail itself.
pub const CONSENT_LIST_TEXT: &str = "Before I start: the AccountSweep tool reads your Gmail itself, with the connection you set up, so I (your AI agent) don't see your emails. I do see the results (names of sites, apps and devices, dates and suggestions) and the pages I open in your browser for you. That passes through your AI provider. The tool runs on this computer, stores only a summary locally, and never sends your data to its authors. Do you agree?";

/// Workflow phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Consent and setup.
    Setup,
    /// Choosing sources.
    Sources,
    /// Reading sources.
    Discover,
    /// Checking what was found (breaches).
    Enrich,
    /// The numbered list: the user chooses what to do.
    Review,
    /// The read-back: the user confirms their choice.
    Approve,
    /// The approved steps, one at a time.
    Act,
    /// Checking a step by reading its page again.
    Verify,
    /// Final report.
    Report,
}

/// Kind of answer the user gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    /// One option.
    Choice,
    /// Several options, comma-separated.
    MultiChoice,
    /// yes or no.
    YesNo,
    /// Free text, passed on word for word.
    Text,
}

/// One option of a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Choice {
    /// Value to pass to `accountsweep answer`.
    pub value: &'static str,
    /// What to show the user.
    pub label: &'static str,
}

/// One Gmail search for the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QueryOut {
    /// Query id (goes into the ingest payload).
    pub id: String,
    /// Gmail search syntax.
    pub q: String,
    /// Result cap.
    pub max_results: u32,
    /// Fields to send besides `message_id` and `from`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_send: Vec<ExtraField>,
}

impl From<&Query> for QueryOut {
    fn from(q: &Query) -> Self {
        QueryOut {
            id: q.id.clone(),
            q: q.q.clone(),
            max_results: q.max_results,
            also_send: q.also_send.clone(),
        }
    }
}

/// What the agent should do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Step {
    /// Run one `accountsweep` command, then call `next` again.
    Run {
        /// The command (argv).
        command: Vec<String>,
        /// What it does, for the user.
        say: String,
    },
    /// Ask the user a question prepared by the tool.
    AskUser {
        /// Answer key.
        key: &'static str,
        /// Question text.
        say: String,
        /// Kind of answer.
        input: InputKind,
        /// Options (for choices).
        #[serde(skip_serializing_if = "Vec::is_empty")]
        options: Vec<Choice>,
        /// Command to record the answer (append the value).
        answer_with: Vec<String>,
    },
    /// Something only the user can do, outside the chat.
    HumanStep {
        /// What to do, for the user.
        say: String,
    },
    /// Run Gmail searches with the agent's connector and pipe the results in.
    ConnectorRead {
        /// Connector to use.
        connector: &'static str,
        /// Searches still to run.
        queries: Vec<QueryOut>,
        /// The only fields to pass on.
        fields: [&'static str; 4],
        /// Command that receives each query's results on stdin.
        ingest_with: Vec<String>,
        /// Short guidance for the agent.
        say: String,
    },
    /// Read the names listed on an account page in the user's browser.
    BrowserRead {
        /// The page (and the ingest kind).
        kind: &'static str,
        /// Its address.
        url: &'static str,
        /// What to send of each item.
        extract: [&'static str; 1],
        /// Command that receives what was read on stdin.
        ingest_with: Vec<String>,
        /// Short guidance for the agent.
        say: String,
    },
    /// Do one approved step in the user's browser (an action card).
    BrowserAct {
        /// The card: page, steps, stops, how to report the result.
        #[serde(flatten)]
        card: Card,
        /// What this step is, for the user.
        say: String,
    },
    /// The sweep is complete; relay the summary.
    Done {
        /// Summary for the user.
        say: String,
    },
}

/// One instruction (`next.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Instruction {
    schema: &'static str,
    /// Workflow phase.
    pub phase: Phase,
    /// What to do.
    #[serde(flatten)]
    pub step: Step,
}

impl Instruction {
    fn new(phase: Phase, step: Step) -> Self {
        Instruction {
            schema: NEXT_SCHEMA,
            phase,
            step,
        }
    }

    /// The text to show the user, whatever the step type.
    pub fn say(&self) -> &str {
        match &self.step {
            Step::Run { say, .. }
            | Step::AskUser { say, .. }
            | Step::HumanStep { say }
            | Step::ConnectorRead { say, .. }
            | Step::BrowserRead { say, .. }
            | Step::BrowserAct { say, .. }
            | Step::Done { say } => say,
        }
    }
}

fn cmd(args: &[&str]) -> Vec<String> {
    std::iter::once("accountsweep")
        .chain(args.iter().copied())
        .map(String::from)
        .collect()
}

/// Gmail queries still to run, in pack order: queries not yet run, and
/// discovery queries whose last round was full (see [`is_full_round`]) and
/// still found new items (so another round, excluding those senders, is
/// worth it).
pub fn pending_queries(store: &Store) -> Result<Vec<&'static Query>> {
    let runs = store.query_runs()?;
    Ok(rules()
        .queries
        .iter()
        .filter(|q| match runs.get(&q.id) {
            None => true,
            Some(run) => {
                q.exclude_known
                    && run.rounds < q.rounds
                    && is_full_round(run.last_received, q.max_results)
                    && run.last_new_items > 0
            }
        })
        .collect())
}

/// Whether a round that returned `received` results may have left more
/// behind: from 3/4 of `max_results` on (D121). The Gmail connector often
/// returns fewer results than asked for even when more match (32 of 40 on
/// real mail), so only a clearly short round shows the search is done.
pub fn is_full_round(received: u32, max_results: u32) -> bool {
    u64::from(received) * 4 >= u64::from(max_results) * 3
}

/// `q` restricted to senders not in `domains`: `(q) -from:(a OR b ...)`,
/// with as many domains as fit in `max_len` (and never more than
/// [`MAX_DISCOVERY_QUERY_LEN`]), in the order given. Domains that aren't
/// plain `[a-z0-9.-]` names are skipped, so nothing from an email can change
/// the query's meaning.
pub fn exclude_senders(
    q: &str,
    domains: impl IntoIterator<Item = String>,
    max_len: usize,
) -> String {
    let max_len = max_len.min(MAX_DISCOVERY_QUERY_LEN);
    let mut out = format!("({q}) -from:(");
    let start = out.len();
    for d in domains {
        if !is_query_safe_domain(&d) {
            continue;
        }
        let sep = if out.len() > start { " OR " } else { "" };
        if out.len() + sep.len() + d.len() + 1 > max_len {
            continue;
        }
        out.push_str(sep);
        out.push_str(&d);
    }
    if out.len() == start {
        return q.to_string();
    }
    out.push(')');
    out
}

/// A discovery query's text for this round, at most `max_len` characters.
/// Excluded first: newsletter platforms (their own search covers them), then
/// senders found by discovery searches (the same kind of search returns them
/// again, so they must stay excluded round after round), then the other
/// known senders; most frequent first within each group. Relays are never
/// excluded: they carry many unrelated brands.
fn discovery_q(query: &Query, store: &Store, max_len: usize) -> Result<String> {
    let r = rules();
    let s = &r.senders;
    let discovery_categories: Vec<Category> = r
        .queries
        .iter()
        .filter(|q| q.exclude_known)
        .map(|q| q.category)
        .collect();
    let known = store
        .sender_domains(&discovery_categories)?
        .into_iter()
        .filter(|d| !s.relays.contains(d) && !s.platforms.contains(d));
    Ok(exclude_senders(
        &query.q,
        s.platforms.iter().cloned().chain(known),
        max_len,
    ))
}

const CONNECTOR_SAY: &str = "Run each search with your Gmail connector, in order. Use only what the search returns: never open or fetch single messages. For each search, pipe {\"schema\":\"accountsweep.ingest.gmail_headers.v1\",\"query_id\":<id>,\"items\":[...]} where each item has message_id and from, plus the fields in that query's also_send (add date only if the search showed it). Empty items list if nothing matched. More searches may follow, even with the same id: run each as given. No Gmail connector? Run `accountsweep skip gmail`.";

/// Size of an instruction as one line of JSON (without the newline).
fn line_len(instruction: &Instruction) -> usize {
    serde_json::to_string(instruction).map_or(usize::MAX, |s| s.len())
}

/// The `connector_read` for the searches to run now. Plain queries come
/// first, as many as fit in one agent output; discovery queries then come
/// one at a time, so each excludes everything found before it, with as many
/// exclusions as the output has room for.
fn connector_read(pending: &[&Query], store: &Store) -> Result<Instruction> {
    let build = |queries: Vec<QueryOut>| {
        Instruction::new(
            Phase::Discover,
            Step::ConnectorRead {
                connector: "gmail",
                queries,
                fields: GMAIL_FIELDS,
                ingest_with: cmd(&["ingest", "--kind", "gmail_headers"]),
                say: CONNECTOR_SAY.into(),
            },
        )
    };
    let mut queries: Vec<QueryOut> = pending
        .iter()
        .filter(|q| !q.exclude_known)
        .map(|q| QueryOut::from(*q))
        .collect();
    if queries.is_empty()
        && let Some(q) = pending.first()
    {
        // One line plus newline must stay within the agent output cap. The
        // exclusions add only `[a-z0-9.-() ]` characters, which JSON doesn't
        // escape, so each one costs exactly its length.
        let base = line_len(&build(vec![QueryOut::from(*q)]));
        let room = AGENT_OUTPUT_LIMIT.saturating_sub(base + 1);
        queries.push(QueryOut {
            q: discovery_q(q, store, q.q.len() + room)?,
            ..QueryOut::from(*q)
        });
    }
    loop {
        let instruction = build(queries.clone());
        if line_len(&instruction) < AGENT_OUTPUT_LIMIT || queries.len() <= 1 {
            return Ok(instruction);
        }
        queries.pop();
    }
}

/// Whether the tool reads Gmail itself: it is connected, or has read it
/// (the user may remove the connection after the scan).
fn own_gmail(store: &Store) -> Result<bool> {
    Ok(gmail_auth::connection(store)? != Connection::None || gmail_scan::finished(store)?)
}

/// Whether everything chosen in Gmail has been read, by either way.
pub fn gmail_read(store: &Store) -> Result<bool> {
    Ok(if own_gmail(store)? {
        gmail_scan::finished(store)?
    } else {
        pending_queries(store)?.is_empty()
    })
}

/// The consent that applies: what the user is asked, and their answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    /// Answer key.
    pub key: &'static str,
    /// The question.
    pub text: &'static str,
    /// `yes`, `no`, or `None` (not asked yet).
    pub answer: Option<String>,
}

/// The consent that applies now. Agreeing to Basic, where the agent reads
/// email headers, covers the narrower one; a no to Basic doesn't answer it.
pub fn consent(store: &Store) -> Result<Consent> {
    let basic = store.answer(CONSENT_KEY)?;
    if basic.as_deref() != Some("yes") && own_gmail(store)? {
        return Ok(Consent {
            key: CONSENT_LIST_KEY,
            text: CONSENT_LIST_TEXT,
            answer: store.answer(CONSENT_LIST_KEY)?,
        });
    }
    Ok(Consent {
        key: CONSENT_KEY,
        text: CONSENT_TEXT,
        answer: basic,
    })
}

/// Fail unless the user agreed to what the agent will see.
pub(crate) fn ensure_consent(store: &Store) -> Result<()> {
    if consent(store)?.answer.as_deref() == Some("yes") {
        return Ok(());
    }
    Err(Error::coded(
        ErrorCode::ConsentRequired,
        "ask for consent first (run `accountsweep next --agent`)",
    ))
}

const SIGN_IN_AGAIN_SAY: &str = "Your Gmail sign-in for AccountSweep has ended (Google ends it after 7 days while your OAuth client is in testing). Open a terminal, run `accountsweep auth gmail`, sign in in the browser window that opens, then tell me you're done. Or tell me to skip Gmail.";

const SCAN_SAY: &str = "Reading your inbox's headers directly from Gmail. This takes several runs of about 90 seconds; no email is shown to me.";

/// The next step to read Gmail with the tool's own connection, if any.
fn own_scan_step(store: &Store) -> Result<Option<Instruction>> {
    if gmail_scan::finished(store)? {
        return Ok(None);
    }
    Ok(Some(Instruction::new(
        Phase::Discover,
        if gmail_auth::connection(store)? == Connection::Ended {
            Step::HumanStep {
                say: SIGN_IN_AGAIN_SAY.into(),
            }
        } else {
            Step::Run {
                command: cmd(&["scan", "gmail", "--agent"]),
                say: SCAN_SAY.into(),
            }
        },
    )))
}

/// The Gmail choice when the tool reads it itself.
const OWN_GMAIL_CHOICE: Choice = Choice {
    value: "gmail",
    label: "My Gmail, read by the AccountSweep tool itself (your AI agent doesn't see your emails)",
};

const SOURCE_CHOICES: [Choice; 2] = [
    Choice {
        value: "gmail",
        label: "My Gmail (sign-ups, receipts, password resets, security alerts, notifications, newsletters)",
    },
    Choice {
        value: pages::SOURCE,
        label: "My Google and Microsoft account pages, read in your browser: connected apps and signed-in devices (their names pass through your AI provider)",
    },
];

/// The format of a page read, for the agent.
fn page_format(kind: PageKind) -> String {
    format!(
        "pipe {{\"schema\":\"accountsweep.ingest.page_items.v1\",\"kind\":\"{}\",\"status\":\"read\",\"items\":[{{\"name\":…}}]}} to ingest_with. Sign-in page, another account than the user's, or no list: status sign_in, different_account or unavailable, no items. Never sign in.",
        kind.as_str()
    )
}

/// Read page `kind`: for discovery, or to check the revokes of `verify`
/// (one read checks them all, D133). The first page's instruction spells
/// out the format; the others, which follow it, refer to it (D129 budget).
pub fn read_instruction(kind: PageKind, verify: &[&Account]) -> Instruction {
    let mut ingest_with = cmd(&["ingest", "--kind", kind.as_str()]);
    let (phase, say) = match verify {
        [] if kind == PageKind::ALL[0] => (
            Phase::Discover,
            format!(
                "Open this page in the user's browser and read only the names of the {} listed; change nothing. Then {}",
                kind.noun(),
                page_format(kind)
            ),
        ),
        [] => (
            Phase::Discover,
            format!(
                "Next page: read only the names of the {} listed and pipe them to ingest_with as for the last page, with kind \"{}\" (same statuses; never sign in).",
                kind.noun(),
                kind.as_str()
            ),
        ),
        items => {
            let names: Vec<String> = items
                .iter()
                .map(|item| {
                    ingest_with.extend(["--verify".to_string(), item.id.clone()]);
                    let name = item.label.as_deref().and_then(pages::clean_name);
                    format!("\"{}\"", name.unwrap_or_default())
                })
                .collect();
            (
                Phase::Verify,
                format!(
                    "{} {} gone? Re-read the names; pipe them to ingest_with as before.",
                    if items.len() == 1 { "Is" } else { "Are" },
                    recipes::joined_names(&names)
                ),
            )
        }
    };
    Instruction::new(
        phase,
        Step::BrowserRead {
            kind: kind.as_str(),
            url: kind.url(),
            extract: ["name"],
            ingest_with,
            say,
        },
    )
}

/// Compute the next instruction. Read-only.
pub fn next(store: &Store) -> Result<Instruction> {
    next_at(store, OffsetDateTime::now_utc())
}

/// [`next`] as of `now` (recommendations and approvals depend on the time).
pub fn next_at(store: &Store, now: OffsetDateTime) -> Result<Instruction> {
    let consent = consent(store)?;
    match consent.answer.as_deref() {
        None => {
            return Ok(Instruction::new(
                Phase::Setup,
                Step::AskUser {
                    key: consent.key,
                    say: consent.text.into(),
                    input: InputKind::YesNo,
                    options: Vec::new(),
                    answer_with: cmd(&["answer", consent.key]),
                },
            ));
        }
        Some("yes") => {}
        Some(_) => {
            return Ok(Instruction::new(
                Phase::Report,
                Step::Done {
                    say: if consent.key == CONSENT_LIST_KEY {
                        "Understood: I won't look at any results. You can use AccountSweep without me: run `accountsweep scan gmail`, then `accountsweep list` in your own terminal. If you change your mind, run `accountsweep consent --reset` and start again."
                    } else {
                        "Understood: nothing was read. Basic mode needs your agreement because your AI agent reads the email information. If you change your mind, run `accountsweep consent --reset` and start again."
                    }
                    .into(),
                },
            ));
        }
    }

    let own_gmail = own_gmail(store)?;
    let Some(sources) = store.answer(SOURCES_KEY)? else {
        let mut options = SOURCE_CHOICES.to_vec();
        if own_gmail {
            options[0] = OWN_GMAIL_CHOICE;
        }
        return Ok(Instruction::new(
            Phase::Sources,
            Step::AskUser {
                key: SOURCES_KEY,
                say: "What should I check?".into(),
                input: InputKind::MultiChoice,
                options,
                answer_with: cmd(&["answer", SOURCES_KEY]),
            },
        ));
    };

    let gmail_selected = sources.split(',').any(|s| s.trim() == "gmail");
    if gmail_selected && store.answer(GMAIL_SKIPPED_KEY)?.is_none() {
        if own_gmail {
            if let Some(step) = own_scan_step(store)? {
                return Ok(step);
            }
        } else {
            let pending = pending_queries(store)?;
            if !pending.is_empty() {
                return connector_read(&pending, store);
            }
        }
    }

    if pages::chosen(store)? && store.answer(BROWSER_SKIPPED_KEY)?.is_none() {
        let read = store.pages_read()?;
        if let Some(kind) = PageKind::ALL
            .into_iter()
            .find(|k| !read.contains(k.as_str()))
        {
            return Ok(read_instruction(kind, &[]));
        }
    }

    if breach_check_due(store)? {
        return Ok(Instruction::new(
            Phase::Enrich,
            Step::Run {
                command: cmd(&["breaches", "--agent"]),
                say: BREACHES_SAY.into(),
            },
        ));
    }

    // The news check isn't part of the sweep (D119): GDELT refuses most
    // requests, so it would stall every sweep. `accountsweep news` runs it
    // when the user asks.
    review_step(store, now)
}

const BREACHES_SAY: &str = "Checking the sites found against Have I Been Pwned's public list of breaches. Only the list is downloaded; nothing about you is sent.";

/// Whether items need (re)checking for breaches: there are items, the user
/// didn't skip the check, and nothing changed since the last check.
fn breach_check_due(store: &Store) -> Result<bool> {
    if store.answer(BREACHES_SKIPPED_KEY)?.is_some() {
        return Ok(false);
    }
    let Some(changed) = store.items_changed_at()? else {
        return Ok(false);
    };
    let parse = |t: &str| OffsetDateTime::parse(t, &Rfc3339).ok();
    Ok(match store.breaches_checked_at()? {
        None => true,
        // Compared as times: as text, "…:57Z" would sort after "…:57.1Z".
        Some(checked) => match (parse(&changed), parse(&checked)) {
            (Some(changed), Some(checked)) => changed > checked,
            _ => true,
        },
    })
}

/// Where the review stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewState {
    /// Nothing chosen (or the last choice expired): show the list.
    Open,
    /// A selection waits for the user's yes to the read-back.
    Pending(Vec<StoredChoice>),
    /// The user approved these.
    Approved(Vec<StoredChoice>),
    /// The user chose to change nothing.
    Closed,
}

/// Whether a choice made at `at` (RFC 3339) is still valid at `now`.
fn fresh(at: Option<&str>, now: OffsetDateTime) -> bool {
    at.and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        .is_some_and(|t| t <= now && now - t < APPROVAL_MAX_AGE)
}

/// Where the review stands at `now` (expired choices don't count).
pub fn review_state(store: &Store, now: OffsetDateTime) -> Result<ReviewState> {
    let pending: Vec<StoredChoice> = store
        .choices("pending")?
        .into_iter()
        .filter(|c| fresh(Some(&c.selected_at), now))
        .collect();
    if !pending.is_empty() {
        return Ok(ReviewState::Pending(pending));
    }
    let approved: Vec<StoredChoice> = store
        .choices("approved")?
        .into_iter()
        .filter(|c| fresh(c.approved_at.as_deref(), now))
        .collect();
    if !approved.is_empty() {
        return Ok(ReviewState::Approved(approved));
    }
    if fresh(store.meta_value(REVIEW_CLOSED_AT)?.as_deref(), now) {
        return Ok(ReviewState::Closed);
    }
    Ok(ReviewState::Open)
}

/// When the user chose to change nothing (RFC 3339), if they did.
pub fn review_closed_at(store: &Store) -> Result<Option<String>> {
    store.meta_value(REVIEW_CLOSED_AT)
}

const REPORT_SAY: &str =
    "Saving a report of what was found and done as a web page on this computer. Nothing is sent.";

/// The `report` run, when the user decided (at `decided`) after the last
/// report was saved.
fn report_step(store: &Store, decided: Option<&str>) -> Result<Option<Instruction>> {
    let decided = decided.and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok());
    let due = match report::last_saved(store)? {
        None => true,
        Some((_, saved)) => decided.is_some_and(|d| d > saved),
    };
    Ok(due.then(|| {
        Instruction::new(
            Phase::Report,
            Step::Run {
                command: cmd(&["report", "--agent"]),
                say: REPORT_SAY.into(),
            },
        )
    }))
}

/// " Your report is saved on this computer: <path> ..." (or nothing).
fn saved_text(store: &Store) -> Result<String> {
    Ok(match report::last_saved(store)? {
        Some((path, _)) => format!(
            " Your report is saved on this computer: {path} (open it in your browser; it lists everything found, what was done and next steps)."
        ),
        None => String::new(),
    })
}

/// After discovery and the breach check: the review list, the read-back to
/// confirm, or the summary once the user has chosen.
fn review_step(store: &Store, now: OffsetDateTime) -> Result<Instruction> {
    let s = store.summary()?;
    if s.total == 0 {
        return Ok(Instruction::new(
            Phase::Report,
            Step::Done {
                say: "I didn't find any accounts linked to your email from the sources checked. Run `accountsweep list` any time to see stored results.".into(),
            },
        ));
    }
    let list = ReviewList::new(store.accounts()?, now.date());
    match review_state(store, now)? {
        ReviewState::Open => {
            let offset = review_offset(store, &list)?;
            Ok(review_page(store, &list, offset)?.0)
        }
        ReviewState::Pending(choices) => {
            let steps = resolve(&list, &choices);
            Ok(Instruction::new(
                Phase::Approve,
                Step::AskUser {
                    key: APPROVE_CONFIRM_KEY,
                    say: read_back(&steps, MAX_SAY_CHARS),
                    input: InputKind::YesNo,
                    options: Vec::new(),
                    answer_with: cmd(&["answer", APPROVE_CONFIRM_KEY]),
                },
            ))
        }
        ReviewState::Approved(choices) => {
            if let Some(step) = act_step(store, &list, &choices)? {
                return Ok(step);
            }
            // The report follows the last decision or result.
            let mut times: Vec<String> = choices
                .iter()
                .filter_map(|c| c.approved_at.clone())
                .collect();
            for c in &choices {
                if let Some(at) = c.approved_at.as_deref() {
                    times.extend(store.result_of(&c.account_id, at)?.map(|(_, t)| t));
                }
            }
            let decided = times
                .iter()
                .max_by_key(|t| OffsetDateTime::parse(t, &Rfc3339).ok());
            if let Some(step) = report_step(store, decided.map(String::as_str))? {
                return Ok(step);
            }
            Ok(Instruction::new(
                Phase::Report,
                Step::Done {
                    say: format!(
                        "{} {}{}",
                        findings_text(store, &s)?,
                        results_text(store, &choices)?,
                        saved_text(store)?
                    ),
                },
            ))
        }
        ReviewState::Closed => {
            if let Some(step) = report_step(store, review_closed_at(store)?.as_deref())? {
                return Ok(step);
            }
            Ok(Instruction::new(
                Phase::Report,
                Step::Done {
                    say: format!(
                        "{} You chose not to change anything. To review the list again, run `accountsweep approve --reset`.{}",
                        findings_text(store, &s)?,
                        saved_text(store)?
                    ),
                },
            ))
        }
    }
}

/// Stored choices with their items, in the order chosen; choices whose item
/// or action can't be read are dropped.
fn resolve<'a>(list: &'a ReviewList, choices: &[StoredChoice]) -> Vec<(&'a Account, UserAction)> {
    choices
        .iter()
        .filter_map(|c| {
            let item = list.items.iter().find(|a| a.id == c.account_id)?;
            Some((item, UserAction::parse(&c.action)?))
        })
        .collect()
}

/// The answers to a guided step; `mark` records the chosen one.
const ACT_CHOICES: [Choice; 3] = [
    Choice {
        value: "done_user_confirmed",
        label: "Done",
    },
    Choice {
        value: "failed",
        label: "I couldn't do it",
    },
    Choice {
        value: "skipped",
        label: "Skip it",
    },
];

/// Added to a card from a recipe nobody has followed on a real account yet.
const DRAFT_NOTE: &str = " Draft steps: follow their intent and stop at surprises.";

/// The answers to the question after a step stopped for the user.
const RESUME_CHOICES: [Choice; 2] = [
    Choice {
        value: "continue",
        label: "I've done it, continue",
    },
    Choice {
        value: "later",
        label: "Leave it for later",
    },
];

/// The next thing to do, in the order the user chose: the page read that
/// checks revokes just marked done (several at once if they are on the
/// same page), the question after a step stopped for the user to sign in
/// or type a code, or the first step without a result (with the other
/// steps done on the same page, in one card, D133).
fn act_step(
    store: &Store,
    list: &ReviewList,
    choices: &[StoredChoice],
) -> Result<Option<Instruction>> {
    let browser = store.answer(BROWSER_SKIPPED_KEY)?.is_none();
    let found = |c: &StoredChoice| list.items.iter().find(|a| a.id == c.account_id);
    for (i, c) in choices.iter().enumerate() {
        let Some(at) = c.approved_at.as_deref() else {
            continue;
        };
        let item = found(c);
        if let Some(step) = store.step_result(&c.account_id, at)? {
            if let Some(item) = item
                && let Some(kind) = pages::verification_due(store, item, &c.action, at)?
            {
                let mut items = vec![item];
                for o in &choices[i + 1..] {
                    if items.len() == recipes::MAX_GROUP {
                        break;
                    }
                    if let (Some(o_at), Some(other)) = (o.approved_at.as_deref(), found(o))
                        && pages::verification_due(store, other, &o.action, o_at)? == Some(kind)
                    {
                        items.push(other);
                    }
                }
                return Ok(Some(read_instruction(kind, &items)));
            }
            if !step.later
                && step
                    .reason
                    .as_deref()
                    .is_some_and(|r| recipes::RESUMABLE.contains(&r))
            {
                return Ok(Some(resume_question(store, list, choices)?));
            }
            continue;
        }
        let (Some(item), Some(action)) = (item, UserAction::parse(&c.action)) else {
            continue;
        };
        if browser {
            let mut others = Vec::new();
            for (j, o) in choices.iter().enumerate().skip(i + 1) {
                let Some(o_at) = o.approved_at.as_deref() else {
                    continue;
                };
                if o.action == c.action
                    && let Some(other) = found(o)
                    && store.step_result(&o.account_id, o_at)?.is_none()
                {
                    others.push((j + 1, other));
                }
            }
            let accounts: Vec<&Account> = others.iter().map(|(_, a)| *a).collect();
            if let Some(card) = recipes::group_card(item, &accounts, action) {
                let positions: Vec<usize> =
                    std::iter::once(i + 1)
                        .chain(card.items.iter().skip(1).filter_map(|id| {
                            others.iter().find(|(_, a)| a.id == *id).map(|(n, _)| *n)
                        }))
                        .collect();
                return Ok(Some(group_instruction(
                    item,
                    action,
                    card,
                    &positions,
                    choices.len(),
                )));
            }
        }
        return Ok(Some(act_instruction(
            item,
            action,
            i + 1,
            choices.len(),
            browser,
        )));
    }
    Ok(None)
}

/// Approved steps `positions` of `total`, done on one page with one card
/// (from [`recipes::group_card`]).
pub fn group_instruction(
    first: &Account,
    action: UserAction,
    card: Card,
    positions: &[usize],
    total: usize,
) -> Instruction {
    let k = card.items.len();
    let what = match (action, first.kind) {
        (UserAction::Revoke, AccountType::ThirdPartyApp) => format!(
            "revoke the access of {k} apps to your {} account",
            review::provider_name(first.provider.as_deref())
        ),
        (UserAction::Logout, AccountType::SignIn) => format!(
            "sign {k} devices out of your {} account",
            review::provider_name(first.provider.as_deref())
        ),
        _ => format!("{} {k} items on {}", action.as_str(), card.site),
    };
    let numbers: Vec<String> = positions.iter().map(ToString::to_string).collect();
    let draft = recipes::get(card.recipe).is_some_and(|r| r.status == recipes::Status::Draft);
    let say = format!(
        "Steps {} of {total}, on one page: {what}.{}{}",
        recipes::joined_names(&numbers),
        if card.agent_clicks {
            ""
        } else {
            " I'll open the page and guide you; you make the clicks."
        },
        if draft { DRAFT_NOTE } else { "" }
    );
    Instruction::new(Phase::Act, Step::BrowserAct { card, say })
}

/// The approved steps that stopped for the user (a sign-in, a code, the
/// wrong account) and that they haven't left for later.
fn stopped_steps<'a>(
    store: &Store,
    choices: &'a [StoredChoice],
) -> Result<Vec<(&'a StoredChoice, String)>> {
    let mut out = Vec::new();
    for c in choices {
        if let Some(at) = c.approved_at.as_deref()
            && let Some(step) = store.step_result(&c.account_id, at)?
            && !step.later
            && let Some(reason) = step
                .reason
                .filter(|r| recipes::RESUMABLE.contains(&r.as_str()))
        {
            out.push((c, reason));
        }
    }
    Ok(out)
}

/// What the user must do themselves after a stop for `reason`.
fn need(reason: &str) -> &'static str {
    match reason {
        "sign_in" => "sign in",
        "password" => "enter your password",
        "two_factor" => "enter a two-step verification code",
        "captcha" => "prove you're not a robot",
        _ => "switch to your own account",
    }
}

/// Ask the user to do what stopped the agent, then carry on (D133).
fn resume_question(
    store: &Store,
    list: &ReviewList,
    choices: &[StoredChoice],
) -> Result<Instruction> {
    let mut sites: Vec<String> = Vec::new();
    let mut needs: Vec<String> = Vec::new();
    for (c, reason) in stopped_steps(store, choices)? {
        let site = list
            .items
            .iter()
            .find(|a| a.id == c.account_id)
            .map(|item| {
                UserAction::parse(&c.action)
                    .and_then(|action| recipes::card(item, action))
                    .and_then(|card| recipes::get(card.recipe))
                    .filter(|r| r.id != recipes::GENERIC)
                    .map_or_else(|| item.site.clone(), |r| r.name.clone())
            })
            .unwrap_or_default();
        if !site.is_empty() && !sites.contains(&site) {
            sites.push(site);
        }
        let need = need(&reason).to_string();
        if !needs.contains(&need) {
            needs.push(need);
        }
    }
    Ok(Instruction::new(
        Phase::Act,
        Step::AskUser {
            key: RESUME_KEY,
            say: format!(
                "Paused on {}: the page needs you to {}. Do that yourself in your browser (I never type passwords or codes), then say continue; or leave it for later.",
                recipes::joined_names(&sites),
                recipes::joined_names(&needs).replace(" and ", " or ")
            ),
            input: InputKind::Choice,
            options: RESUME_CHOICES.to_vec(),
            answer_with: cmd(&["answer", RESUME_KEY]),
        },
    ))
}

/// Answer the question after a stop: `continue` gives the stopped steps
/// back (they come as cards again), `later` leaves them as they are.
pub fn resume(store: &Store, value: &str, now: OffsetDateTime) -> Result<()> {
    if value != "continue" && value != "later" {
        return Err(invalid(RESUME_KEY, "continue or later"));
    }
    let choices = match review_state(store, now)? {
        ReviewState::Approved(choices) => choices,
        _ => Vec::new(),
    };
    let stopped = stopped_steps(store, &choices)?;
    if stopped.is_empty() {
        return Err(Error::coded(
            ErrorCode::InvalidAnswer,
            "no step is waiting for you to sign in or type a code; run `accountsweep next --agent`",
        ));
    }
    let steps: Vec<(&str, &str, &str)> = stopped
        .iter()
        .map(|(c, _)| {
            (
                c.account_id.as_str(),
                c.approved_at.as_deref().unwrap_or_default(),
                c.action.as_str(),
            )
        })
        .collect();
    store.resume_steps(&steps, value, &timestamp(now))
}

/// Approved step `n` of `total`: an action card for the agent's browser,
/// or, without a browser (D123) or a page to open, a step the user does
/// themselves, guided, answered with `accountsweep mark`. Cards the agent
/// may not click (`delete`, sites without a recipe) still go to the
/// browser: the agent opens the page and guides, the user clicks.
pub fn act_instruction(
    item: &Account,
    action: UserAction,
    n: usize,
    total: usize,
    browser: bool,
) -> Instruction {
    // The name as the card shows it: cleaned and short, so the step stays
    // within its budget (D129) whatever an email called the app or device.
    let mut shown = item.clone();
    shown.label = item.label.as_deref().and_then(recipes::short_name);
    let head = format!(
        "Step {n} of {total}: {}.",
        review::step_text(&shown, action)
    );
    let guided = |say: String| {
        Instruction::new(
            Phase::Act,
            Step::AskUser {
                key: ACT_KEY,
                say,
                input: InputKind::Choice,
                options: ACT_CHOICES.to_vec(),
                answer_with: cmd(&["mark", &item.id]),
            },
        )
    };
    match recipes::card(item, action) {
        Some(card) if browser => {
            let draft =
                recipes::get(card.recipe).is_some_and(|r| r.status == recipes::Status::Draft);
            let say = format!(
                "{head}{}{}",
                if card.agent_clicks {
                    ""
                } else {
                    " I'll open the page and guide you; you make the clicks."
                },
                if draft { DRAFT_NOTE } else { "" }
            );
            Instruction::new(Phase::Act, Step::BrowserAct { card, say })
        }
        Some(card) => {
            let steps: Vec<String> = card
                .steps
                .iter()
                .enumerate()
                .map(|(i, s)| format!("{}. {s}", i + 1))
                .collect();
            guided(format!(
                "{head} Open {} and:\n{}\nIt worked if: {}\nSay when it's done, if you couldn't do it, or to skip it.",
                card.url,
                steps.join("\n"),
                card.success
            ))
        }
        None => guided(format!(
            "{head} I don't know this site's address, so I can't open it. If you know where you signed up, do it there yourself.\nSay when it's done, if you couldn't do it, or to skip it."
        )),
    }
}

/// Results of steps, counted in words: "2 done (1 checked on the page)",
/// "1 skipped", ... Empty if there are none.
pub(crate) fn result_counts<'a>(results: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut count = std::collections::BTreeMap::<&str, usize>::new();
    for r in results {
        *count.entry(r).or_default() += 1;
    }
    let n = |k: &str| count.get(k).copied().unwrap_or(0);
    let verified = n("done_verified");
    let done = verified + n("done_user_confirmed");
    let mut parts = Vec::new();
    if done > 0 {
        parts.push(match verified {
            0 => format!("{done} done"),
            v => format!("{done} done ({v} checked on the page)"),
        });
    }
    for (key, text) in [
        ("handed_to_user", "left for you to finish"),
        ("failed", "couldn't be done"),
        ("skipped", "skipped"),
    ] {
        if n(key) > 0 {
            parts.push(format!("{} {text}", n(key)));
        }
    }
    parts
}

/// "Of the 3 steps you approved: 2 done, 1 skipped. ..."
fn results_text(store: &Store, choices: &[StoredChoice]) -> Result<String> {
    let mut results = Vec::with_capacity(choices.len());
    for c in choices {
        if let Some(at) = c.approved_at.as_deref()
            && let Some((result, _)) = store.result_of(&c.account_id, at)?
        {
            results.push(result);
        }
    }
    let parts = result_counts(results.iter().map(String::as_str));
    let total = choices.len();
    Ok(format!(
        "Of the {total} step{} you approved: {}. `accountsweep log` lists what was done; `accountsweep approve --reset` starts the review again.",
        if total == 1 { "" } else { "s" },
        parts.join(", ")
    ))
}

/// What `accountsweep mark` recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Marked {
    /// The item.
    pub item: String,
    /// The approved action.
    pub action: String,
    /// The result stored.
    pub result: String,
    /// Why the step stopped, if it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Why the stored result differs from the one given, if it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

/// Record what happened to an approved step (`accountsweep mark`). Only
/// items with a current approval can be marked; `done_verified` is the
/// tool's to give (it compares the page before and after), so an agent's
/// claim of it is stored as `done_user_confirmed`. `reason` says why a
/// step stopped (`handed_to_user` or `failed` only, D133).
pub fn mark(
    store: &Store,
    item: &str,
    result: &str,
    reason: Option<&str>,
    now: OffsetDateTime,
) -> Result<Marked> {
    ensure_consent(store)?;
    let result = result.trim().to_ascii_lowercase();
    if !recipes::RESULTS.contains(&result.as_str()) {
        return Err(Error::coded(
            ErrorCode::InvalidAnswer,
            format!(
                "unknown result '{result}': use one of {}",
                recipes::RESULTS.join(", ")
            ),
        ));
    }
    let reason = reason.map(|r| r.trim().to_ascii_lowercase());
    if let Some(r) = &reason {
        if !recipes::REASONS.contains(&r.as_str()) {
            return Err(Error::coded(
                ErrorCode::InvalidAnswer,
                format!(
                    "unknown reason '{r}': use one of {}",
                    recipes::REASONS.join(", ")
                ),
            ));
        }
        if result != "handed_to_user" && result != "failed" {
            return Err(Error::coded(
                ErrorCode::InvalidAnswer,
                "a reason goes only with handed_to_user or failed",
            ));
        }
    }
    let approved = match review_state(store, now)? {
        ReviewState::Approved(choices) => choices,
        _ => Vec::new(),
    };
    let Some((choice, approved_at)) = approved
        .iter()
        .find(|c| c.account_id == item)
        .and_then(|c| Some((c, c.approved_at.as_deref()?)))
    else {
        return Err(Error::coded(
            ErrorCode::NotApproved,
            format!(
                "'{item}' has no approved step (approvals last 24 hours), so nothing may be done to it. Run `accountsweep next --agent`."
            ),
        ));
    };
    if store.page_checked(item, approved_at)? {
        return Err(Error::coded(
            ErrorCode::InvalidAnswer,
            format!(
                "the page was already read again to check this step on '{item}': its result stays as the check found it"
            ),
        ));
    }
    let (stored, note) = if result == "done_verified" {
        (
            "done_user_confirmed",
            Some(
                "Stored as done_user_confirmed: only the tool's own check of the page marks a step verified.",
            ),
        )
    } else {
        (result.as_str(), None)
    };
    store.record_result(
        item,
        &choice.action,
        approved_at,
        stored,
        reason.as_deref(),
        &timestamp(now),
    )?;
    Ok(Marked {
        item: item.to_string(),
        action: choice.action.clone(),
        result: stored.to_string(),
        reason,
        note,
    })
}

/// The page the review shows now: the stored offset, or the first page if
/// the list got shorter.
fn review_offset(store: &Store, list: &ReviewList) -> Result<usize> {
    let offset = store
        .meta_value(REVIEW_OFFSET)?
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    Ok(if offset < list.items.len() { offset } else { 0 })
}

/// One page of the review from `offset`: as many items (up to
/// [`MAX_PAGE_ITEMS`]) as fit in one `say` and one agent output. Returns the
/// instruction and how many items it shows.
fn review_page(store: &Store, list: &ReviewList, offset: usize) -> Result<(Instruction, usize)> {
    let total = list.items.len();
    let header = if offset == 0 {
        format!(
            "{} {}{}",
            found_text(&store.summary()?),
            short_breach_text(store)?,
            news_text(store)?
        )
    } else {
        String::new()
    };
    let build = |count: usize| {
        let lines: Vec<String> = (offset + 1..=offset + count)
            .filter_map(|n| list.item(n).map(|a| review::line(n, a)))
            .collect();
        let range = format!("({}-{} of {total})", offset + 1, offset + count);
        let intro = if offset == 0 {
            format!("{header} My suggestions, most urgent first {range}:")
        } else {
            format!("More of my suggestions {range}:")
        };
        let say = format!(
            "{intro}\n{}\n{}",
            lines.join("\n"),
            reply_help(offset + count < total)
        );
        let mut answer_with = cmd(&["approve", "--list"]);
        answer_with.push(list.token.clone());
        answer_with.push("--chat".into());
        Instruction::new(
            Phase::Review,
            Step::AskUser {
                key: REVIEW_KEY,
                say,
                input: InputKind::Text,
                options: Vec::new(),
                answer_with,
            },
        )
    };
    let mut count = MAX_PAGE_ITEMS.min(total - offset);
    loop {
        let instruction = build(count);
        let fits = instruction.say().chars().count() <= MAX_SAY_CHARS
            && line_len(&instruction) < AGENT_OUTPUT_LIMIT;
        if fits || count <= 1 {
            return Ok((instruction, count));
        }
        count -= 1;
    }
}

/// What the breach check found, in one short sentence for the review.
fn short_breach_text(store: &Store) -> Result<String> {
    if store.answer(BREACHES_SKIPPED_KEY)?.is_some() {
        return Ok("The breach check was skipped.".into());
    }
    let c = store.breach_counts()?;
    let checked = match c.breached {
        0 => format!(
            "None of the {} sites checked is in Have I Been Pwned's list of known breaches.",
            c.checked
        ),
        n => format!(
            "{n} of the {} sites checked had a known breach (Have I Been Pwned).",
            c.checked
        ),
    };
    Ok(match c.not_checked {
        0 => checked,
        1 => format!("{checked} 1 item couldn't be checked (site unknown)."),
        n => format!("{checked} {n} items couldn't be checked (sites unknown)."),
    })
}

/// What was found and what the breach check said, for the final summary.
fn findings_text(store: &Store, s: &Summary) -> Result<String> {
    let breaches = if store.answer(BREACHES_SKIPPED_KEY)?.is_some() {
        "The breach check was skipped.".to_string()
    } else {
        breach_text(&store.breach_counts()?)
    };
    let news = news_text(store)?;
    Ok(format!("{} {breaches}{news}", found_text(s)))
}

/// " Recent news names 1 of the 9 sites searched." once the user ran the
/// news check; empty otherwise. Sites that couldn't be searched are said to
/// be.
fn news_text(store: &Store) -> Result<String> {
    if store.answer(NEWS_KEY)?.as_deref() != Some("yes") {
        return Ok(String::new());
    }
    if store.answer(NEWS_SKIPPED_KEY)?.is_some() {
        return Ok(" The news check was skipped.".into());
    }
    let c = news::counts(store)?;
    if c.searched + c.not_checked == 0 {
        return Ok(String::new());
    }
    let mut text = match c.with_news {
        0 => format!(
            " No recent security news (last 3 months) names any of the {} sites searched.",
            c.searched
        ),
        n => format!(
            " Recent security news names {n} of the {} sites searched (see the list).",
            c.searched
        ),
    };
    if c.not_checked > 0 {
        text.push_str(&format!(" {} couldn't be searched.", c.not_checked));
    }
    Ok(text)
}

/// What `accountsweep approve --chat` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ChatOutcome {
    /// The next page will be shown.
    Page {
        /// First item number of that page.
        from: usize,
    },
    /// The user chose to change nothing.
    Nothing,
    /// A selection waits for the user's yes.
    Selected {
        /// How many items.
        items: usize,
        /// The read-back to confirm (for people; `next` asks it).
        #[serde(skip)]
        read_back: String,
    },
}

/// Read the user's reply to the review list (`accountsweep approve --chat`).
/// `token` must name the list the user saw.
pub fn approve_chat(
    store: &Store,
    token: &str,
    reply: &str,
    now: OffsetDateTime,
) -> Result<ChatOutcome> {
    ensure_consent(store)?;
    let list = ReviewList::new(store.accounts()?, now.date());
    if list.items.is_empty() || token != list.token {
        return Err(Error::coded(
            ErrorCode::ListChanged,
            "the list changed since it was shown, so its numbers may point at other items. Run `accountsweep next --agent` and show the user the new list.",
        ));
    }
    let ts = timestamp(now);
    match review::parse_reply(reply, &list)? {
        Reply::More => {
            let offset = review_offset(store, &list)?;
            let (_, shown) = review_page(store, &list, offset)?;
            let from = if offset + shown < list.items.len() {
                offset + shown
            } else {
                0
            };
            store.set_meta_value(REVIEW_OFFSET, Some(&from.to_string()))?;
            Ok(ChatOutcome::Page { from: from + 1 })
        }
        Reply::Nothing => {
            store.clear_approvals(false)?;
            store.set_meta_value(REVIEW_OFFSET, None)?;
            store.set_meta_value(REVIEW_CLOSED_AT, Some(&ts))?;
            store.log(&[NewEntry::event(Event::NothingChosen)])?;
            Ok(ChatOutcome::Nothing)
        }
        Reply::Select(chosen) => {
            let steps: Vec<(&Account, UserAction)> = chosen
                .iter()
                .filter_map(|(n, action)| Some((list.item(*n)?, *action)))
                .collect();
            let rows: Vec<(String, &str)> = steps
                .iter()
                .map(|(a, action)| (a.id.clone(), action.as_str()))
                .collect();
            store.set_pending_selection(&rows, &ts)?;
            Ok(ChatOutcome::Selected {
                items: steps.len(),
                read_back: read_back(&steps, MAX_SAY_CHARS),
            })
        }
    }
}

/// Forget every choice and show the review again (`approve --reset`).
pub fn reset_review(store: &Store) -> Result<()> {
    store.clear_approvals(false)?;
    store.set_meta_value(REVIEW_OFFSET, None)?;
    store.set_meta_value(REVIEW_CLOSED_AT, None)?;
    store.log(&[NewEntry::event(Event::ChoicesReset)])
}

fn timestamp(t: OffsetDateTime) -> String {
    t.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// What the breach check found. "No known breach" only means none is
/// public in the catalog, so the text never calls anything safe.
fn breach_text(c: &BreachCounts) -> String {
    let checked = match c.breached {
        0 => format!(
            "None of the {} sites checked is in Have I Been Pwned's list of known breaches (that only means no breach of them is public).",
            c.checked
        ),
        1 => format!(
            "1 of the {} sites checked had a known breach (Have I Been Pwned); run `accountsweep list` to see which.",
            c.checked
        ),
        n => format!(
            "{n} of the {} sites checked had a known breach (Have I Been Pwned); run `accountsweep list` to see which.",
            c.checked
        ),
    };
    match c.not_checked {
        0 => checked,
        1 => format!(
            "{checked} 1 item couldn't be checked (its mail came through a bulk-email service, so its site is unknown)."
        ),
        n => format!(
            "{checked} {n} items couldn't be checked (their mail came through a bulk-email service, so their sites are unknown)."
        ),
    }
}

fn found_text(s: &Summary) -> String {
    let count = |k: &str| s.by_type.get(k).copied().unwrap_or(0);
    let mut parts = Vec::new();
    for (key, singular, plural) in [
        ("account", "account", "accounts"),
        ("subscription", "subscription", "subscriptions"),
        ("third_party_app", "connected app", "connected apps"),
        ("sign_in", "sign-in alert", "sign-in alerts"),
        (
            "newsletter",
            "newsletter or mailing list",
            "newsletters or mailing lists",
        ),
    ] {
        let n = count(key);
        if n > 0 {
            parts.push(format!("{n} {}", if n == 1 { singular } else { plural }));
        }
    }
    format!(
        "Found {} item{} linked to your email: {}.",
        s.total,
        if s.total == 1 { "" } else { "s" },
        parts.join(", ")
    )
}

/// Record an answer to a question the tool asked.
pub fn answer(store: &Store, key: &str, value: &str) -> Result<()> {
    let value = value.trim().to_ascii_lowercase();
    match key {
        CONSENT_KEY => {
            if value != "yes" && value != "no" {
                return Err(invalid(key, "yes or no"));
            }
        }
        CONSENT_LIST_KEY => {
            if !own_gmail(store)? {
                return Err(Error::coded(
                    ErrorCode::InvalidAnswer,
                    "that question is only for a Gmail connected with `accountsweep auth gmail`; run `accountsweep next --agent`",
                ));
            }
            if value != "yes" && value != "no" {
                return Err(invalid(key, "yes or no"));
            }
        }
        NEWS_KEY => {
            ensure_consent(store)?;
            if value != "yes" && value != "no" {
                return Err(invalid(key, "yes or no"));
            }
        }
        SOURCES_KEY => {
            ensure_consent(store)?;
            let chosen: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .collect();
            let allowed: Vec<&str> = SOURCE_CHOICES.iter().map(|c| c.value).collect();
            if chosen.is_empty() || chosen.iter().any(|c| !allowed.contains(c)) {
                return Err(invalid(key, &allowed.join(", ")));
            }
        }
        APPROVE_CONFIRM_KEY => return confirm(store, &value, OffsetDateTime::now_utc()),
        RESUME_KEY => return resume(store, &value, OffsetDateTime::now_utc()),
        REVIEW_KEY => {
            return Err(Error::coded(
                ErrorCode::InvalidAnswer,
                "the review is answered with `accountsweep approve --list <token> --chat \"<reply>\"` (the command `next` gives)",
            ));
        }
        other => {
            return Err(Error::coded(
                ErrorCode::InvalidAnswer,
                format!("'{other}' is not a question the tool asked"),
            ));
        }
    }
    store.set_answer(key, &value)?;
    let entry = match (key, value.as_str()) {
        (CONSENT_KEY, "yes") => NewEntry::event(Event::ConsentGiven),
        (CONSENT_KEY, _) => NewEntry::event(Event::ConsentRefused),
        (CONSENT_LIST_KEY, "yes") => NewEntry::with_detail(Event::ConsentGiven, "results_only"),
        (CONSENT_LIST_KEY, _) => NewEntry::with_detail(Event::ConsentRefused, "results_only"),
        (NEWS_KEY, "yes") => NewEntry::event(Event::NewsAllowed),
        (NEWS_KEY, _) => NewEntry::event(Event::NewsRefused),
        _ => NewEntry::with_detail(Event::SourcesChosen, &value),
    };
    store.log(&[entry])
}

/// Withdraw consent (`consent --reset`): the tool asks again before reading
/// anything. Returns whether there was an answer to withdraw.
pub fn withdraw_consent(store: &Store) -> Result<bool> {
    let mut answered = false;
    for key in [CONSENT_KEY, CONSENT_LIST_KEY] {
        if store.answer(key)?.is_some() {
            store.remove_answer(key)?;
            answered = true;
        }
    }
    if !answered {
        return Ok(false);
    }
    store.log(&[NewEntry::event(Event::ConsentWithdrawn)])?;
    Ok(true)
}

/// The user's yes or no to the read-back of their selection.
pub fn confirm(store: &Store, value: &str, now: OffsetDateTime) -> Result<()> {
    if !matches!(review_state(store, now)?, ReviewState::Pending(_)) {
        return Err(Error::coded(
            ErrorCode::InvalidAnswer,
            "there's no selection waiting for a yes; run `accountsweep next --agent`",
        ));
    }
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" => {
            store.approve_pending(&timestamp(now))?;
            store.set_meta_value(REVIEW_OFFSET, None)?;
            store.set_meta_value(REVIEW_CLOSED_AT, None)
        }
        "no" => {
            store.clear_approvals(true)?;
            store.log(&[NewEntry::event(Event::PlanDeclined)])
        }
        _ => Err(invalid(APPROVE_CONFIRM_KEY, "yes or no")),
    }
}

fn invalid(key: &str, expected: &str) -> Error {
    Error::coded(
        ErrorCode::InvalidAnswer,
        format!("invalid answer for '{key}': expected {expected}"),
    )
}

/// Skip a step: Gmail (the agent has no connector) or the breach check
/// (the catalog can't be downloaded).
pub fn skip(store: &Store, source: &str) -> Result<()> {
    match source {
        "gmail" => store.set_answer(GMAIL_SKIPPED_KEY, "yes")?,
        "breaches" => store.set_answer(BREACHES_SKIPPED_KEY, "yes")?,
        "browser" => store.set_answer(BROWSER_SKIPPED_KEY, "yes")?,
        other => {
            return Err(Error::coded(
                ErrorCode::InvalidAnswer,
                format!("unknown step '{other}'. Supported: gmail, breaches, browser"),
            ));
        }
    }
    store.log(&[NewEntry::with_detail(Event::StepSkipped, source)])
}

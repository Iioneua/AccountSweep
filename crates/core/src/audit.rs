//! The audit log: what the user decided and what was done, kept until
//! `purge` (SPEC §11, D13, D47).
//!
//! Rows are append-only (database triggers refuse UPDATE and DELETE) and
//! form a SHA-256 hash chain: each row's hash covers its content and the
//! previous row's hash, so changing, removing or inserting a row breaks
//! every hash after it. The latest hash is also kept as `audit_head` in
//! `meta`, so removing the newest rows shows too. `verify` walks the chain.
//!
//! Honest limit (SECURITY.md): someone who can rewrite the database file can
//! rebuild a whole valid chain. The chain makes tampering visible; it can't
//! prevent it.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::error::Result;
use crate::model::sha256_hex;

/// `prev_hash` of the first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// `meta` key holding `<seq>:<hash>` of the newest entry.
const HEAD_KEY: &str = "audit_head";

/// Domain separator, so these hashes never match hashes of anything else.
const HASH_TAG: &str = "accountsweep.audit.v1";

/// What happened. The names are stable: they are stored and hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The user agreed to what their AI provider will see.
    ConsentGiven,
    /// The user declined.
    ConsentRefused,
    /// The user withdrew consent (`consent --reset`).
    ConsentWithdrawn,
    /// The user chose the sources to check (detail: the sources).
    SourcesChosen,
    /// A step was skipped (detail: the step).
    StepSkipped,
    /// The user agreed to the news check (site names go to GDELT).
    NewsAllowed,
    /// The user declined the news check.
    NewsRefused,
    /// One item of a plan the user confirmed (item + action).
    PlanApproved,
    /// The user said no to the read-back of their selection.
    PlanDeclined,
    /// The user chose to change nothing.
    NothingChosen,
    /// Every choice was forgotten (`approve --reset`).
    ChoicesReset,
    /// What happened to an approved step (item + action; detail: the result).
    ResultMarked,
    /// The tool re-read the page after a revoke (item + action; detail:
    /// `done_verified`, `failed`, or `unchecked` when it couldn't read it).
    ResultVerified,
    /// The user's answer to picking a stopped step up again (item + action;
    /// detail: `continue` or `later`).
    StepResumed,
    /// The user connected the tool to their Gmail (Advanced, own sign-in).
    GmailConnected,
    /// The tool's Gmail connection was removed (`auth revoke`).
    GmailDisconnected,
}

impl Event {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            Event::ConsentGiven => "consent_given",
            Event::ConsentRefused => "consent_refused",
            Event::ConsentWithdrawn => "consent_withdrawn",
            Event::SourcesChosen => "sources_chosen",
            Event::StepSkipped => "step_skipped",
            Event::NewsAllowed => "news_allowed",
            Event::NewsRefused => "news_refused",
            Event::PlanApproved => "plan_approved",
            Event::PlanDeclined => "plan_declined",
            Event::NothingChosen => "nothing_chosen",
            Event::ChoicesReset => "choices_reset",
            Event::ResultMarked => "result_marked",
            Event::ResultVerified => "result_verified",
            Event::StepResumed => "step_resumed",
            Event::GmailConnected => "gmail_connected",
            Event::GmailDisconnected => "gmail_disconnected",
        }
    }
}

/// An entry to append.
#[derive(Debug, Clone, Copy)]
pub struct NewEntry<'a> {
    /// What happened.
    pub event: Event,
    /// The item it concerns.
    pub item: Option<&'a str>,
    /// The action (`logout`, `revoke`, `delete`).
    pub action: Option<&'a str>,
    /// A short, non-personal detail (a source or step name).
    pub detail: Option<&'a str>,
}

impl<'a> NewEntry<'a> {
    /// An entry with only an event.
    pub fn event(event: Event) -> Self {
        NewEntry {
            event,
            item: None,
            action: None,
            detail: None,
        }
    }

    /// An entry with an event and a detail.
    pub fn with_detail(event: Event, detail: &'a str) -> Self {
        NewEntry {
            detail: Some(detail),
            ..NewEntry::event(event)
        }
    }
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// Position in the log, from 1.
    pub seq: i64,
    /// When (RFC 3339).
    pub at: String,
    /// What happened.
    pub event: String,
    /// The item it concerns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// The action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// A short detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Hash of the entry before (or [`GENESIS`]).
    #[serde(skip)]
    pub prev_hash: String,
    /// This entry's hash.
    #[serde(skip)]
    pub hash: String,
}

/// SHA-256 over the entry's fields and the previous hash, as one JSON array
/// (quoting and escaping make the encoding unambiguous).
#[allow(clippy::too_many_arguments)]
fn entry_hash(
    seq: i64,
    at: &str,
    event: &str,
    item: Option<&str>,
    action: Option<&str>,
    detail: Option<&str>,
    prev_hash: &str,
) -> String {
    let canonical =
        serde_json::json!([HASH_TAG, seq, at, event, item, action, detail, prev_hash]).to_string();
    sha256_hex(&canonical, 64)
}

/// Append entries at time `at`, in order. Call inside the transaction that
/// makes the change they record, so both are kept or neither.
pub(crate) fn append(conn: &Connection, at: &str, entries: &[NewEntry<'_>]) -> Result<()> {
    let last: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (mut seq, mut prev) = last.unwrap_or((0, GENESIS.to_string()));
    for e in entries {
        seq += 1;
        let event = e.event.as_str();
        let hash = entry_hash(seq, at, event, e.item, e.action, e.detail, &prev);
        conn.execute(
            "INSERT INTO audit_log (seq, at, event, item, action, detail, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![seq, at, event, e.item, e.action, e.detail, prev, hash],
        )?;
        prev = hash;
    }
    if !entries.is_empty() {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![HEAD_KEY, format!("{seq}:{prev}")],
        )?;
    }
    Ok(())
}

/// Every entry, oldest first.
pub(crate) fn entries(conn: &Connection) -> Result<Vec<Entry>> {
    let mut stmt = conn.prepare(
        "SELECT seq, at, event, item, action, detail, prev_hash, hash
         FROM audit_log ORDER BY seq",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Entry {
                seq: r.get(0)?,
                at: r.get(1)?,
                event: r.get(2)?,
                item: r.get(3)?,
                action: r.get(4)?,
                detail: r.get(5)?,
                prev_hash: r.get(6)?,
                hash: r.get(7)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// The result of walking the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// Entries in the log.
    pub entries: usize,
    /// Whether every check passed.
    pub intact: bool,
    /// The first entry that failed a check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bad_entry: Option<i64>,
    /// What is wrong, for people.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl Verification {
    fn broken(entries: usize, bad_entry: Option<i64>, problem: String) -> Self {
        Verification {
            entries,
            intact: false,
            bad_entry,
            problem: Some(problem),
        }
    }
}

/// Check the whole chain and the stored head.
pub(crate) fn verify(conn: &Connection) -> Result<Verification> {
    let rows = entries(conn)?;
    let n = rows.len();
    let mut prev = GENESIS.to_string();
    for (i, e) in rows.iter().enumerate() {
        let expected_seq = i64::try_from(i).unwrap_or(i64::MAX) + 1;
        if e.seq != expected_seq || e.prev_hash != prev {
            return Ok(Verification::broken(
                n,
                Some(e.seq),
                format!(
                    "entry {} doesn't follow the one before it: an entry was removed or inserted.",
                    e.seq
                ),
            ));
        }
        let hash = entry_hash(
            e.seq,
            &e.at,
            &e.event,
            e.item.as_deref(),
            e.action.as_deref(),
            e.detail.as_deref(),
            &e.prev_hash,
        );
        if hash != e.hash {
            return Ok(Verification::broken(
                n,
                Some(e.seq),
                format!(
                    "entry {} doesn't match its hash: it was changed after it was written.",
                    e.seq
                ),
            ));
        }
        prev = hash;
    }
    let head: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [HEAD_KEY], |r| {
            r.get(0)
        })
        .optional()?;
    let last = rows.last().map(|e| format!("{}:{}", e.seq, e.hash));
    if head != last {
        let recorded = head
            .as_deref()
            .and_then(|h| h.split_once(':'))
            .map_or("none", |(seq, _)| seq)
            .to_string();
        return Ok(Verification::broken(
            n,
            rows.last().map(|e| e.seq),
            format!(
                "the log ends at entry {n}, but the newest entry recorded is {recorded}: entries were removed or the log was replaced."
            ),
        ));
    }
    Ok(Verification {
        entries: n,
        intact: true,
        bad_entry: None,
        problem: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_covers_every_field_and_the_link() {
        let base = entry_hash(1, "t", "e", Some("i"), Some("a"), Some("d"), GENESIS);
        assert_eq!(base.len(), 64);
        for other in [
            entry_hash(2, "t", "e", Some("i"), Some("a"), Some("d"), GENESIS),
            entry_hash(1, "u", "e", Some("i"), Some("a"), Some("d"), GENESIS),
            entry_hash(1, "t", "f", Some("i"), Some("a"), Some("d"), GENESIS),
            entry_hash(1, "t", "e", None, Some("a"), Some("d"), GENESIS),
            entry_hash(1, "t", "e", Some("i"), Some("b"), Some("d"), GENESIS),
            entry_hash(1, "t", "e", Some("i"), Some("a"), None, GENESIS),
            entry_hash(1, "t", "e", Some("i"), Some("a"), Some("d"), &base),
            // Moving text between fields changes the hash too.
            entry_hash(1, "t", "e", Some("ia"), Some(""), Some("d"), GENESIS),
        ] {
            assert_ne!(base, other);
        }
    }
}

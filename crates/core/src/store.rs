//! Local storage: one SQLite file in the user's data folder.
//!
//! Basic mode keeps the database unencrypted, protected by user-only file
//! permissions (SPEC §11.2); the encrypted build is an Advanced feature.
//! Secure-delete is on, so removed rows are overwritten on disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::{self, Entry, Event, NewEntry, Verification};
use crate::classify::{match_key, site_match_keys};
use crate::error::Result;
use crate::model::{
    Account, AccountType, Breach, BreachMatch, NAMED_APP_CONFIDENCE, NewsMention,
    UNNAMED_ALERT_CONFIDENCE, site_confidence,
};
use crate::rules::{Category, rules};

/// Database file name inside the data folder.
pub const DB_FILE: &str = "accountsweep.db";

/// Current schema version (SQLite `user_version`).
const SCHEMA_VERSION: i32 = 10;

const MIGRATION_1: &str = "
CREATE TABLE answers (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    answered_at TEXT NOT NULL
) STRICT;

CREATE TABLE accounts (
    id          TEXT PRIMARY KEY,
    site        TEXT NOT NULL,
    domain      TEXT,
    kind        TEXT NOT NULL,
    label       TEXT,
    provider    TEXT,
    confidence  INTEGER NOT NULL DEFAULT 0,
    first_seen  TEXT,
    last_seen   TEXT,
    status      TEXT NOT NULL DEFAULT 'new',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;

CREATE TABLE sightings (
    id            INTEGER PRIMARY KEY,
    account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    source        TEXT NOT NULL,
    category      TEXT NOT NULL,
    seen_on       TEXT,
    sender_domain TEXT,
    message_hash  TEXT NOT NULL,
    UNIQUE (source, message_hash)
) STRICT;

CREATE INDEX sightings_account ON sightings(account_id);

CREATE TABLE query_runs (
    query_id TEXT PRIMARY KEY,
    items    INTEGER NOT NULL,
    ran_at   TEXT NOT NULL
) STRICT;
";

/// Rounds of discovery searches: how often each ran and what the last
/// round brought, to decide whether another round is worth it.
const MIGRATION_2: &str = "
ALTER TABLE query_runs ADD COLUMN rounds INTEGER NOT NULL DEFAULT 1;
ALTER TABLE query_runs ADD COLUMN last_received INTEGER NOT NULL DEFAULT 0;
ALTER TABLE query_runs ADD COLUMN last_new_items INTEGER NOT NULL DEFAULT 0;
";

/// Site items linked to a connected app of the same name: the provider the
/// user signed in with there.
const MIGRATION_3: &str = "
ALTER TABLE accounts ADD COLUMN signed_in_with TEXT;
";

/// The breach check: HIBP's catalog (public data, replaced on each
/// download), which items match which breach, and small state values.
const MIGRATION_4: &str = "
CREATE TABLE breach_catalog (
    name         TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    domain       TEXT NOT NULL,
    breach_date  TEXT NOT NULL,
    added_date   TEXT NOT NULL,
    pwn_count    INTEGER NOT NULL,
    data_classes TEXT NOT NULL,
    verified     INTEGER NOT NULL
) STRICT;

CREATE INDEX breach_catalog_domain ON breach_catalog(domain);

CREATE TABLE account_breaches (
    account_id  TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    breach_name TEXT NOT NULL,
    match       TEXT NOT NULL,
    PRIMARY KEY (account_id, breach_name)
) STRICT;

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
";

/// The user's choices from the review: one row per item to act on, bound to
/// the item's domain at the time (an item whose domain changed is no longer
/// approved). `pending` rows wait for the user's explicit yes to the
/// read-back; `approved` rows have it.
const MIGRATION_5: &str = "
CREATE TABLE approvals (
    account_id  TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status      TEXT NOT NULL CHECK (status IN ('pending', 'approved')),
    action      TEXT NOT NULL CHECK (action IN ('logout', 'revoke', 'delete')),
    domain      TEXT,
    position    INTEGER NOT NULL,
    selected_at TEXT NOT NULL,
    approved_at TEXT,
    PRIMARY KEY (account_id, status)
) STRICT;
";

/// The opt-in news check: when each site (registrable domain) was searched,
/// how it went, and the articles kept (public news, replaced on each search).
const MIGRATION_6: &str = "
CREATE TABLE news_checks (
    domain     TEXT PRIMARY KEY,
    status     TEXT NOT NULL CHECK (status IN ('ok', 'failed', 'skipped')),
    checked_at TEXT NOT NULL
) STRICT;

CREATE TABLE news_mentions (
    domain  TEXT NOT NULL REFERENCES news_checks(domain) ON DELETE CASCADE,
    rank    INTEGER NOT NULL,
    about   TEXT NOT NULL,
    title   TEXT NOT NULL,
    url     TEXT NOT NULL,
    outlet  TEXT NOT NULL,
    seen_on TEXT NOT NULL,
    tier    INTEGER NOT NULL,
    PRIMARY KEY (domain, rank)
) STRICT;
";

/// The audit log (`audit` module): append-only, enforced by triggers; only
/// `purge` removes it, with the whole file. `item` has no foreign key on
/// purpose: entries outlive the item rows they name.
const MIGRATION_7: &str = "
CREATE TABLE audit_log (
    seq       INTEGER PRIMARY KEY CHECK (seq > 0),
    at        TEXT NOT NULL,
    event     TEXT NOT NULL,
    item      TEXT,
    action    TEXT,
    detail    TEXT,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
) STRICT;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
";

/// What happened to each approved step (`accountsweep mark`), bound to the
/// approval it belongs to: a new approval starts with no results. `reason`:
/// why a step stopped (one of `recipes::REASONS`); `resume = 'later'`: the
/// user chose not to pick a stopped step up again. (Migrations 8 and 9 never
/// left the M3 branch, so they were changed in place, D133.)
const MIGRATION_8: &str = "
CREATE TABLE action_results (
    account_id  TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    action      TEXT NOT NULL CHECK (action IN ('logout', 'revoke', 'delete')),
    result      TEXT NOT NULL CHECK (result IN
        ('done_verified', 'done_user_confirmed', 'handed_to_user', 'failed', 'skipped')),
    reason      TEXT CHECK (reason IS NULL OR reason IN
        ('sign_in', 'password', 'two_factor', 'captcha', 'payment', 'different_account',
         'unexpected_warning', 'wrong_page', 'button_missing')),
    resume      TEXT CHECK (resume IS NULL OR resume = 'later'),
    marked_at   TEXT NOT NULL,
    PRIMARY KEY (account_id, approved_at),
    CHECK (reason IS NULL OR result IN ('handed_to_user', 'failed'))
) STRICT;
";

/// Account pages the agent read in the browser (`pages`): each read (for
/// discovery, or to check revokes), the items its page listed, and the
/// approved steps a read checked (at most one check per approval).
const MIGRATION_9: &str = "
CREATE TABLE page_reads (
    id       INTEGER PRIMARY KEY,
    kind     TEXT NOT NULL CHECK (kind IN
        ('google_connections', 'google_devices', 'microsoft_apps', 'microsoft_devices')),
    status   TEXT NOT NULL CHECK (status IN
        ('read', 'sign_in', 'different_account', 'unavailable')),
    purpose  TEXT NOT NULL CHECK (purpose IN ('discover', 'check')),
    read_at  TEXT NOT NULL
) STRICT;

CREATE TABLE page_checks (
    read_id     INTEGER NOT NULL REFERENCES page_reads(id) ON DELETE CASCADE,
    account_id  TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    PRIMARY KEY (account_id, approved_at)
) STRICT;

CREATE TABLE page_items (
    read_id    INTEGER NOT NULL REFERENCES page_reads(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (read_id, account_id)
) STRICT;
";

/// The tool's own Gmail scan (Advanced): which messages it has read, so none
/// is fetched twice. Only a hash of each id is kept.
const MIGRATION_10: &str = "
CREATE TABLE gmail_scanned (
    message_hash TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;
";

/// `meta` key: when the breach catalog was downloaded (RFC 3339).
const CATALOG_FETCHED_AT: &str = "hibp_catalog_fetched_at";
/// `meta` key: when items were last matched against the catalog.
const BREACHES_CHECKED_AT: &str = "breaches_checked_at";

/// What the breach check looked at. Sites are counted once however many
/// items share their domain (several publications on one newsletter
/// platform are one account at the platform).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct BreachCounts {
    /// Sites (distinct domains of site items) matched against the catalog.
    pub checked: u32,
    /// Site items without a domain (bulk-relay mail): not checked.
    pub not_checked: u32,
    /// Checked sites with at least one known breach.
    pub breached: u32,
}

/// One site's news check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewsCheck {
    /// `ok`, `failed` or `skipped`.
    pub status: String,
    /// When it ran (RFC 3339).
    pub checked_at: String,
    /// Articles kept.
    pub mentions: u32,
}

/// One stored choice from the review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredChoice {
    /// The item.
    pub account_id: String,
    /// `logout`, `revoke` or `delete`.
    pub action: String,
    /// When it was chosen (RFC 3339).
    pub selected_at: String,
    /// When the user confirmed it (RFC 3339), for approved rows.
    pub approved_at: Option<String>,
}

/// What is known about one search that ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryRun {
    /// How many times its results were ingested.
    pub rounds: u32,
    /// Results received in the last round.
    pub last_received: u32,
    /// Items the last round created.
    pub last_new_items: u32,
}

/// Default data folder: the user's local (non-roaming) app-data directory,
/// e.g. `%LOCALAPPDATA%\AccountSweep\data` on Windows.
pub fn default_home() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "AccountSweep").map(|d| d.data_local_dir().to_path_buf())
}

pub(crate) fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// Create the data folder if missing, readable by the user only on Unix.
/// An existing folder chosen by the user is left as is.
fn ensure_data_dir(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        // Windows: %LOCALAPPDATA% is already restricted to the user by default ACLs.
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// One email sighting to store.
#[derive(Debug, Clone)]
pub struct NewSighting {
    /// Account the email belongs to.
    pub account_id: String,
    /// Display name used if the account is new.
    pub site: String,
    /// Registrable domain, when known.
    pub domain: Option<String>,
    /// Initial type (fixed for alert items; recomputed for site items).
    pub kind: AccountType,
    /// App or device name (alert items).
    pub label: Option<String>,
    /// Provider (alert items only). Items with a provider keep a fixed type.
    pub provider: Option<String>,
    /// Email category.
    pub category: Category,
    /// Email date (YYYY-MM-DD).
    pub seen_on: Option<String>,
    /// Registrable domain of the sender.
    pub sender_domain: String,
    /// Hash of the message id (the id itself is not stored).
    pub message_hash: String,
}

/// What was recorded for one approved step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    /// One of `recipes::RESULTS`.
    pub result: String,
    /// Why it stopped (one of `recipes::REASONS`), if it did.
    pub reason: Option<String>,
    /// The user chose to leave a stopped step for later.
    pub later: bool,
    /// When (RFC 3339).
    pub marked_at: String,
}

/// One item a page listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewPageItem {
    /// An item AccountSweep already has.
    Known(String),
    /// A new connected app or device.
    New {
        /// Its id.
        id: String,
        /// Display name.
        site: String,
        /// The app or device name, cleaned.
        label: String,
        /// The provider's domain.
        domain: &'static str,
    },
}

/// One read of an account page, to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPageRead<'a> {
    /// The page (`pages::PageKind` string form).
    pub kind: &'a str,
    /// `read`, `sign_in`, `different_account` or `unavailable`.
    pub status: &'a str,
    /// What it listed (empty unless read).
    pub items: Vec<NewPageItem>,
    /// For a check after revokes: each step checked (item, approval time)
    /// and its result now (logged; stored when the page was read).
    pub checks: Vec<(&'a str, &'a str, &'a str)>,
    /// When (RFC 3339).
    pub read_at: &'a str,
}

/// What storing a page read did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageStored {
    /// Items the read created.
    pub new_items: u32,
}

/// Item counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    /// Total items.
    pub total: u32,
    /// Items per type.
    pub by_type: BTreeMap<String, u32>,
}

/// Handle to the local database.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open (and create or migrate) the database in `home`.
    pub fn open(home: &Path) -> Result<Self> {
        ensure_data_dir(home)?;
        let path = home.join(DB_FILE);
        let conn = Connection::open(&path)?;
        restrict_file(&path)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "secure_delete", true)?;
        let store = Store { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<()> {
        let version: i32 = self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        for (target, sql) in [
            (1, MIGRATION_1),
            (2, MIGRATION_2),
            (3, MIGRATION_3),
            (4, MIGRATION_4),
            (5, MIGRATION_5),
            (6, MIGRATION_6),
            (7, MIGRATION_7),
            (8, MIGRATION_8),
            (9, MIGRATION_9),
            (10, MIGRATION_10),
        ] {
            if version < target {
                let tx = self.conn.unchecked_transaction()?;
                tx.execute_batch(sql)?;
                tx.pragma_update(None, "user_version", target)?;
                tx.commit()?;
            }
        }
        debug_assert_eq!(SCHEMA_VERSION, 10, "add the new migration above");
        Ok(())
    }

    /// A recorded answer.
    pub fn answer(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM answers WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// When an answer was recorded (RFC 3339).
    pub fn answered_at(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT answered_at FROM answers WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Record (or replace) an answer.
    pub fn set_answer(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO answers (key, value, answered_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, answered_at = excluded.answered_at",
            params![key, value, now()],
        )?;
        Ok(())
    }

    /// Forget an answer.
    pub fn remove_answer(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM answers WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Ids of Gmail queries already ingested.
    pub fn completed_queries(&self) -> Result<BTreeSet<String>> {
        Ok(self.query_runs()?.into_keys().collect())
    }

    /// Gmail queries already ingested, with their round counts.
    pub fn query_runs(&self) -> Result<BTreeMap<String, QueryRun>> {
        let mut stmt = self
            .conn
            .prepare("SELECT query_id, rounds, last_received, last_new_items FROM query_runs")?;
        let runs = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    QueryRun {
                        rounds: r.get(1)?,
                        last_received: r.get(2)?,
                        last_new_items: r.get(3)?,
                    },
                ))
            })?
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(runs)
    }

    /// Registrable sender domains seen so far: those with mail in one of the
    /// `first` categories come first, then the rest; most frequent first
    /// within each group.
    pub fn sender_domains(&self, first: &[Category]) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT sender_domain, category, COUNT(*) FROM sightings
             WHERE sender_domain IS NOT NULL GROUP BY sender_domain, category",
        )?;
        // domain → (has mail in a `first` category, total mail)
        let mut stats: BTreeMap<String, (bool, u32)> = BTreeMap::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u32>(2)?,
            ))
        })?;
        for row in rows {
            let (domain, category, count) = row?;
            let entry = stats.entry(domain).or_default();
            entry.0 |= Category::parse(&category).is_some_and(|c| first.contains(&c));
            entry.1 += count;
        }
        let mut domains: Vec<(String, (bool, u32))> = stats.into_iter().collect();
        // Stable sort: ties stay in alphabetical order.
        domains.sort_by_key(|(_, (preferred, count))| (!preferred, std::cmp::Reverse(*count)));
        Ok(domains.into_iter().map(|(d, _)| d).collect())
    }

    /// Store a batch of sightings for one query in a single transaction.
    /// `received` is how many results the agent sent (for round decisions).
    /// Returns how many sightings were new. A message already stored (e.g.
    /// found by an earlier search) is skipped, so it can't create an item.
    pub fn ingest_batch(
        &self,
        query_id: &str,
        received: u32,
        sightings: &[NewSighting],
    ) -> Result<u32> {
        let tx = self.conn.unchecked_transaction()?;
        let ts = now();
        let (new, new_items) = add_sightings(&tx, sightings, &ts)?;
        tx.execute(
            "INSERT INTO query_runs (query_id, items, ran_at, rounds, last_received, last_new_items)
             VALUES (?1, ?2, ?3, 1, ?4, ?5)
             ON CONFLICT(query_id) DO UPDATE SET
               items = items + excluded.items, ran_at = excluded.ran_at, rounds = rounds + 1,
               last_received = excluded.last_received, last_new_items = excluded.last_new_items",
            params![
                query_id,
                u32::try_from(sightings.len()).unwrap_or(u32::MAX),
                ts,
                received,
                new_items
            ],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// Store what the tool's own Gmail scan read: the sightings, and the
    /// hash of every message read (also those that gave no sighting).
    /// Returns how many sightings were new.
    pub fn record_scan(&self, read: &[String], sightings: &[NewSighting]) -> Result<u32> {
        let tx = self.conn.unchecked_transaction()?;
        let (new, _) = add_sightings(&tx, sightings, &now())?;
        {
            let mut insert =
                tx.prepare("INSERT OR IGNORE INTO gmail_scanned (message_hash) VALUES (?1)")?;
            for hash in read {
                insert.execute([hash])?;
            }
        }
        tx.commit()?;
        Ok(new)
    }

    /// Whether the tool's own Gmail scan already read a message.
    pub fn is_scanned(&self, message_hash: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM gmail_scanned WHERE message_hash = ?1)",
            [message_hash],
            |r| r.get(0),
        )?)
    }

    /// How many messages the tool's own Gmail scan has read.
    pub fn scanned_count(&self) -> Result<u32> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM gmail_scanned", [], |r| r.get(0))?)
    }

    /// All items, most confident first.
    pub fn accounts(&self) -> Result<Vec<Account>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, site, domain, kind, label, provider, confidence, first_seen, last_seen, status,
                    signed_in_with
             FROM accounts ORDER BY confidence DESC, site COLLATE NOCASE ASC, id ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_account)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter().map(|a| self.fill(a)).collect()
    }

    /// One item by id.
    pub fn account(&self, id: &str) -> Result<Option<Account>> {
        let found = self
            .conn
            .query_row(
                "SELECT id, site, domain, kind, label, provider, confidence, first_seen, last_seen, status,
                    signed_in_with
                 FROM accounts WHERE id = ?1",
                [id],
                row_to_account,
            )
            .optional()?;
        found.map(|a| self.fill(a)).transpose()
    }

    fn evidence(&self, id: &str) -> Result<BTreeMap<String, u32>> {
        let mut stmt = self.conn.prepare(
            "SELECT category, COUNT(*) FROM sightings WHERE account_id = ?1 GROUP BY category",
        )?;
        let map = stmt
            .query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))?
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(map)
    }

    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Record a site's news check, replacing the earlier one.
    pub fn record_news(
        &self,
        domain: &str,
        status: &str,
        mentions: &[NewsMention],
        checked_at: &str,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM news_checks WHERE domain = ?1", [domain])?;
        tx.execute(
            "INSERT INTO news_checks (domain, status, checked_at) VALUES (?1, ?2, ?3)",
            params![domain, status, checked_at],
        )?;
        for (rank, m) in mentions.iter().enumerate() {
            tx.execute(
                "INSERT INTO news_mentions (domain, rank, about, title, url, outlet, seen_on, tier)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    domain,
                    i64::try_from(rank).unwrap_or(i64::MAX),
                    m.about,
                    m.title,
                    m.url,
                    m.outlet,
                    m.seen_on,
                    m.tier
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Every site's news check, by domain.
    pub fn news_checks(&self) -> Result<BTreeMap<String, NewsCheck>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.domain, c.status, c.checked_at,
                    (SELECT COUNT(*) FROM news_mentions m WHERE m.domain = c.domain)
             FROM news_checks c",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    NewsCheck {
                        status: r.get(1)?,
                        checked_at: r.get(2)?,
                        mentions: r.get(3)?,
                    },
                ))
            })?
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(rows)
    }

    /// News kept for a site, best first.
    fn news_of(&self, domain: &str) -> Result<Vec<NewsMention>> {
        let mut stmt = self.conn.prepare(
            "SELECT about, title, url, outlet, seen_on, tier FROM news_mentions
             WHERE domain = ?1 ORDER BY rank",
        )?;
        let rows = stmt
            .query_map([domain], |r| {
                Ok(NewsMention {
                    about: r.get(0)?,
                    title: r.get(1)?,
                    url: r.get(2)?,
                    outlet: r.get(3)?,
                    seen_on: r.get(4)?,
                    tier: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Breaches and news of a loaded item.
    fn fill(&self, mut a: Account) -> Result<Account> {
        a.evidence = self.evidence(&a.id)?;
        a.breaches = self.breaches_of(&a.id)?;
        if a.provider.is_none()
            && let Some(domain) = &a.domain
        {
            a.news = self.news_of(domain)?;
        }
        if let Some(kind) = crate::pages::PageKind::of(&a) {
            a.on_page = self.listed_on(kind.as_str(), &a.id)?;
        }
        Ok(a)
    }

    /// A small state value.
    pub fn meta_value(&self, key: &str) -> Result<Option<String>> {
        self.meta(key)
    }

    /// Set (or, with `None`, remove) a small state value.
    pub fn set_meta_value(&self, key: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => {
                let tx = self.conn.unchecked_transaction()?;
                set_meta(&tx, key, v)?;
                tx.commit()?;
            }
            None => {
                self.conn
                    .execute("DELETE FROM meta WHERE key = ?1", [key])?;
            }
        }
        Ok(())
    }

    /// Replace the pending selection (waiting for the user's yes) with
    /// `choices`, in the order given, each bound to the item's current domain.
    pub fn set_pending_selection(&self, choices: &[(String, &str)], now: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM approvals WHERE status = 'pending'", [])?;
        for (position, (id, action)) in choices.iter().enumerate() {
            tx.execute(
                "INSERT INTO approvals (account_id, status, action, domain, position, selected_at)
                 SELECT id, 'pending', ?2, domain, ?3, ?4 FROM accounts WHERE id = ?1",
                params![id, action, i64::try_from(position).unwrap_or(i64::MAX), now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The user said yes to the read-back: the pending selection replaces
    /// any earlier approvals, and each approved item goes into the audit log
    /// in the same transaction. Returns how many items were approved.
    pub fn approve_pending(&self, now: &str) -> Result<u32> {
        let tx = self.conn.unchecked_transaction()?;
        let pending: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT account_id, action FROM approvals WHERE status = 'pending' ORDER BY position",
            )?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let entries: Vec<NewEntry<'_>> = pending
            .iter()
            .map(|(id, action)| NewEntry {
                item: Some(id),
                action: Some(action),
                ..NewEntry::event(Event::PlanApproved)
            })
            .collect();
        audit::append(&tx, now, &entries)?;
        tx.execute("DELETE FROM approvals WHERE status = 'approved'", [])?;
        let n = tx.execute(
            "UPDATE approvals SET status = 'approved', approved_at = ?1 WHERE status = 'pending'",
            [now],
        )?;
        tx.commit()?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// Record what happened to one approved step (replacing an earlier
    /// result for the same approval), and log it in the same transaction
    /// (detail `result` or `result:reason`).
    pub fn record_result(
        &self,
        account_id: &str,
        action: &str,
        approved_at: &str,
        result: &str,
        reason: Option<&str>,
        now: &str,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO action_results (account_id, approved_at, action, result, reason, marked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(account_id, approved_at) DO UPDATE SET
                 action = excluded.action, result = excluded.result, reason = excluded.reason,
                 resume = NULL, marked_at = excluded.marked_at",
            params![account_id, approved_at, action, result, reason, now],
        )?;
        let detail = match reason {
            Some(r) => format!("{result}:{r}"),
            None => result.to_string(),
        };
        audit::append(
            &tx,
            now,
            &[NewEntry {
                item: Some(account_id),
                action: Some(action),
                detail: Some(&detail),
                ..NewEntry::event(Event::ResultMarked)
            }],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// What was recorded for one approved step, with why it stopped.
    pub fn step_result(&self, account_id: &str, approved_at: &str) -> Result<Option<StepResult>> {
        Ok(self
            .conn
            .query_row(
                "SELECT result, reason, resume, marked_at FROM action_results
                 WHERE account_id = ?1 AND approved_at = ?2",
                params![account_id, approved_at],
                |r| {
                    Ok(StepResult {
                        result: r.get(0)?,
                        reason: r.get(1)?,
                        later: r.get::<_, Option<String>>(2)?.is_some(),
                        marked_at: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// The user's answer to picking stopped steps up again: `continue`
    /// forgets their results (each card comes back), `later` keeps them.
    /// Logged per step, in one transaction.
    pub fn resume_steps(
        &self,
        steps: &[(&str, &str, &str)],
        answer: &str,
        now: &str,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let mut entries = Vec::with_capacity(steps.len());
        for &(account_id, approved_at, action) in steps {
            if answer == "continue" {
                tx.execute(
                    "DELETE FROM action_results WHERE account_id = ?1 AND approved_at = ?2",
                    params![account_id, approved_at],
                )?;
            } else {
                tx.execute(
                    "UPDATE action_results SET resume = 'later' WHERE account_id = ?1 AND approved_at = ?2",
                    params![account_id, approved_at],
                )?;
            }
            entries.push(NewEntry {
                item: Some(account_id),
                action: Some(action),
                detail: Some(answer),
                ..NewEntry::event(Event::StepResumed)
            });
        }
        audit::append(&tx, now, &entries)?;
        tx.commit()?;
        Ok(())
    }

    /// The result recorded for one approved step: (result, when).
    pub fn result_of(
        &self,
        account_id: &str,
        approved_at: &str,
    ) -> Result<Option<(String, String)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT result, marked_at FROM action_results
                 WHERE account_id = ?1 AND approved_at = ?2",
                params![account_id, approved_at],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Store one read of an account page in a single transaction: new items,
    /// the read and what it listed. A check after a revoke also stores the
    /// step's new result, and logs the check (`unchecked` when the page
    /// couldn't be read).
    pub fn record_page_read(&self, read: &NewPageRead<'_>) -> Result<PageStored> {
        let tx = self.conn.unchecked_transaction()?;
        let mut new_items = 0u32;
        let mut ids = Vec::with_capacity(read.items.len());
        for item in &read.items {
            match item {
                NewPageItem::Known(id) => ids.push(id.clone()),
                NewPageItem::New {
                    id,
                    site,
                    label,
                    domain,
                } => {
                    let provider = if *domain == "google.com" {
                        "google"
                    } else {
                        "microsoft"
                    };
                    let kind = if read.kind.ends_with("_devices") {
                        AccountType::SignIn
                    } else {
                        AccountType::ThirdPartyApp
                    };
                    new_items += u32::try_from(tx.execute(
                        "INSERT OR IGNORE INTO accounts
                           (id, site, domain, kind, label, provider, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                        params![
                            id,
                            site,
                            domain,
                            kind.as_str(),
                            label,
                            provider,
                            read.read_at
                        ],
                    )?)
                    .unwrap_or(0);
                    ids.push(id.clone());
                }
            }
        }
        let purpose = if read.checks.is_empty() {
            "discover"
        } else {
            "check"
        };
        tx.execute(
            "INSERT INTO page_reads (kind, status, purpose, read_at) VALUES (?1, ?2, ?3, ?4)",
            params![read.kind, read.status, purpose, read.read_at],
        )?;
        let read_id = tx.last_insert_rowid();
        for id in &ids {
            tx.execute(
                "INSERT OR IGNORE INTO page_items (read_id, account_id) VALUES (?1, ?2)",
                params![read_id, id],
            )?;
        }
        if new_items > 0 {
            // A new named app may belong to a site found earlier.
            let mut touched: BTreeSet<String> = ids.iter().cloned().collect();
            let mut stmt = tx.prepare("SELECT id FROM accounts WHERE provider IS NULL")?;
            for id in stmt.query_map([], |r| r.get::<_, String>(0))? {
                touched.insert(id?);
            }
            drop(stmt);
            let apps = connected_apps(&tx)?;
            for id in &touched {
                refresh_account(&tx, id, read.read_at, &apps)?;
            }
        }
        for &(item, approved_at, verdict) in &read.checks {
            tx.execute(
                "INSERT INTO page_checks (read_id, account_id, approved_at) VALUES (?1, ?2, ?3)",
                params![read_id, item, approved_at],
            )?;
            let action: Option<String> = tx
                .query_row(
                    "SELECT action FROM action_results WHERE account_id = ?1 AND approved_at = ?2",
                    params![item, approved_at],
                    |r| r.get(0),
                )
                .optional()?;
            if read.status == "read" {
                tx.execute(
                    "UPDATE action_results SET result = ?3, reason = NULL, marked_at = ?4
                     WHERE account_id = ?1 AND approved_at = ?2",
                    params![item, approved_at, verdict, read.read_at],
                )?;
            }
            audit::append(
                &tx,
                read.read_at,
                &[NewEntry {
                    item: Some(item),
                    action: action.as_deref(),
                    detail: Some(if read.status == "read" {
                        verdict
                    } else {
                        "unchecked"
                    }),
                    ..NewEntry::event(Event::ResultVerified)
                }],
            )?;
        }
        tx.commit()?;
        Ok(PageStored { new_items })
    }

    /// Pages read for discovery (not to check a revoke), whatever came of it.
    pub fn pages_read(&self) -> Result<BTreeSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT kind FROM page_reads WHERE purpose = 'discover'")?;
        let kinds = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        Ok(kinds)
    }

    /// Named items of a provider and kind: (id, label), oldest first.
    pub fn page_candidates(
        &self,
        provider: &str,
        kind: AccountType,
    ) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, label FROM accounts
             WHERE provider = ?1 AND kind = ?2 AND label IS NOT NULL ORDER BY created_at, id",
        )?;
        let rows = stmt
            .query_map(params![provider, kind.as_str()], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Whether a page read already checked the step approved at
    /// `approved_at` on `account_id`.
    pub fn page_checked(&self, account_id: &str, approved_at: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM page_checks WHERE account_id = ?1 AND approved_at = ?2)",
            params![account_id, approved_at],
            |r| r.get(0),
        )?)
    }

    /// Whether the last successful read of `kind` listed `account_id`
    /// (`None`: the page was never read).
    fn listed_on(&self, kind: &str, account_id: &str) -> Result<Option<bool>> {
        let latest: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM page_reads WHERE kind = ?1 AND status = 'read'
                 ORDER BY id DESC LIMIT 1",
                [kind],
                |r| r.get(0),
            )
            .optional()?;
        let Some(read_id) = latest else {
            return Ok(None);
        };
        Ok(Some(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM page_items WHERE read_id = ?1 AND account_id = ?2)",
            params![read_id, account_id],
            |r| r.get(0),
        )?))
    }

    /// Append entries to the audit log, at the current time.
    pub fn log(&self, entries: &[NewEntry<'_>]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        audit::append(&tx, &now(), entries)?;
        tx.commit()?;
        Ok(())
    }

    /// Every audit-log entry, oldest first.
    pub fn audit_entries(&self) -> Result<Vec<Entry>> {
        audit::entries(&self.conn)
    }

    /// Walk the audit log's hash chain.
    pub fn verify_audit_log(&self) -> Result<Verification> {
        audit::verify(&self.conn)
    }

    /// Forget choices: the pending selection only, or everything.
    pub fn clear_approvals(&self, pending_only: bool) -> Result<()> {
        if pending_only {
            self.conn
                .execute("DELETE FROM approvals WHERE status = 'pending'", [])?;
        } else {
            self.conn.execute("DELETE FROM approvals", [])?;
        }
        Ok(())
    }

    /// Stored choices with one status (`pending` or `approved`), in the
    /// order chosen. Rows whose item's domain changed since are left out.
    pub fn choices(&self, status: &str) -> Result<Vec<StoredChoice>> {
        let mut stmt = self.conn.prepare(
            "SELECT ap.account_id, ap.action, ap.selected_at, ap.approved_at
             FROM approvals ap JOIN accounts a ON a.id = ap.account_id
             WHERE ap.status = ?1 AND ap.domain IS a.domain
             ORDER BY ap.position",
        )?;
        let rows = stmt
            .query_map([status], |r| {
                Ok(StoredChoice {
                    account_id: r.get(0)?,
                    action: r.get(1)?,
                    selected_at: r.get(2)?,
                    approved_at: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// When the breach catalog was downloaded (RFC 3339), if ever.
    pub fn catalog_fetched_at(&self) -> Result<Option<String>> {
        self.meta(CATALOG_FETCHED_AT)
    }

    /// When items were last matched against the breach catalog, if ever.
    pub fn breaches_checked_at(&self) -> Result<Option<String>> {
        self.meta(BREACHES_CHECKED_AT)
    }

    /// When any item last changed (RFC 3339), if there are items.
    pub fn items_changed_at(&self) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT MAX(updated_at) FROM accounts", [], |r| r.get(0))?)
    }

    /// Replace the stored breach catalog with a new download.
    pub fn replace_catalog(&self, catalog: &[Breach], fetched_at: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM account_breaches", [])?;
        tx.execute("DELETE FROM breach_catalog", [])?;
        {
            let mut insert = tx.prepare(
                "INSERT OR REPLACE INTO breach_catalog
                 (name, title, domain, breach_date, added_date, pwn_count, data_classes, verified)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for b in catalog {
                let classes =
                    serde_json::to_string(&b.data_classes).unwrap_or_else(|_| "[]".into());
                insert.execute(params![
                    b.name,
                    b.title,
                    b.domain,
                    b.breach_date,
                    b.added_date,
                    i64::try_from(b.pwn_count).unwrap_or(i64::MAX),
                    classes,
                    b.verified,
                ])?;
            }
        }
        set_meta(&tx, CATALOG_FETCHED_AT, fetched_at)?;
        tx.commit()?;
        Ok(())
    }

    /// Match every site item against the stored catalog by domain, replacing
    /// earlier matches. Items from Google or Microsoft alerts (connected
    /// apps, sign-ins) aren't site accounts and are left out.
    pub fn match_breaches(&self, checked_at: &str) -> Result<BreachCounts> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM account_breaches", [])?;
        tx.execute(
            "INSERT INTO account_breaches (account_id, breach_name, match)
             SELECT a.id, c.name, 'domain'
             FROM accounts a JOIN breach_catalog c ON c.domain = a.domain
             WHERE a.provider IS NULL",
            [],
        )?;
        set_meta(&tx, BREACHES_CHECKED_AT, checked_at)?;
        tx.commit()?;
        self.breach_counts()
    }

    /// Item counts of the last breach check, from what is stored now.
    pub fn breach_counts(&self) -> Result<BreachCounts> {
        Ok(self.conn.query_row(
            "SELECT
                COUNT(DISTINCT domain),
                COUNT(*) FILTER (WHERE domain IS NULL),
                (SELECT COUNT(DISTINCT a.domain)
                 FROM account_breaches ab JOIN accounts a ON a.id = ab.account_id)
             FROM accounts WHERE provider IS NULL",
            [],
            |r| {
                Ok(BreachCounts {
                    checked: r.get(0)?,
                    not_checked: r.get(1)?,
                    breached: r.get(2)?,
                })
            },
        )?)
    }

    /// Known breaches of one item, newest first.
    fn breaches_of(&self, id: &str) -> Result<Vec<Breach>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.name, c.title, c.domain, c.breach_date, c.added_date, c.pwn_count,
                    c.data_classes, c.verified, ab.match
             FROM account_breaches ab JOIN breach_catalog c ON c.name = ab.breach_name
             WHERE ab.account_id = ?1
             ORDER BY c.breach_date DESC, c.name ASC",
        )?;
        let rows = stmt
            .query_map([id], |r| {
                let classes: String = r.get(6)?;
                let pwn: i64 = r.get(5)?;
                let matched: String = r.get(8)?;
                Ok(Breach {
                    name: r.get(0)?,
                    title: r.get(1)?,
                    domain: r.get(2)?,
                    breach_date: r.get(3)?,
                    added_date: r.get(4)?,
                    pwn_count: u64::try_from(pwn).unwrap_or(0),
                    data_classes: serde_json::from_str(&classes).unwrap_or_default(),
                    verified: r.get(7)?,
                    matched_by: BreachMatch::parse(&matched),
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Item counts by type.
    pub fn summary(&self) -> Result<Summary> {
        let mut stmt = self
            .conn
            .prepare("SELECT kind, COUNT(*) FROM accounts GROUP BY kind")?;
        let by_type = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))?
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(Summary {
            total: by_type.values().sum(),
            by_type,
        })
    }
}

/// Store sightings that are new, creating their items, and recompute what
/// they touch. Returns (new sightings, new items).
fn add_sightings(
    tx: &rusqlite::Transaction<'_>,
    sightings: &[NewSighting],
    ts: &str,
) -> Result<(u32, u32)> {
    let mut new = 0u32;
    let mut new_items = 0u32;
    let mut touched = BTreeSet::new();
    let mut new_app = false;
    for s in sightings {
        let known: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sightings WHERE source = 'gmail' AND message_hash = ?1)",
            [&s.message_hash],
            |r| r.get(0),
        )?;
        if known {
            continue;
        }
        new_items += u32::try_from(tx.execute(
            "INSERT OR IGNORE INTO accounts
               (id, site, domain, kind, label, provider, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                s.account_id,
                s.site,
                s.domain,
                s.kind.as_str(),
                s.label,
                s.provider,
                ts
            ],
        )?)
        .unwrap_or(0);
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO sightings
               (account_id, source, category, seen_on, sender_domain, message_hash)
             VALUES (?1, 'gmail', ?2, ?3, ?4, ?5)",
            params![
                s.account_id,
                s.category.as_str(),
                s.seen_on,
                s.sender_domain,
                s.message_hash
            ],
        )?;
        if inserted > 0 {
            new += 1;
            touched.insert(s.account_id.clone());
            new_app |= s.kind == AccountType::ThirdPartyApp && s.label.is_some();
        }
    }
    // A new named app may belong to a site found earlier: look at every
    // site item again. Otherwise only the items this batch touched.
    if new_app {
        let mut stmt = tx.prepare("SELECT id FROM accounts WHERE provider IS NULL")?;
        for id in stmt.query_map([], |r| r.get::<_, String>(0))? {
            touched.insert(id?);
        }
    }
    let apps = connected_apps(tx)?;
    for id in &touched {
        refresh_account(tx, id, ts, &apps)?;
    }
    Ok((new, new_items))
}

fn set_meta(tx: &rusqlite::Transaction<'_>, key: &str, value: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn row_to_account(r: &rusqlite::Row<'_>) -> rusqlite::Result<Account> {
    let kind: String = r.get(3)?;
    let confidence: i64 = r.get(6)?;
    Ok(Account {
        id: r.get(0)?,
        site: r.get(1)?,
        domain: r.get(2)?,
        kind: AccountType::parse(&kind).unwrap_or(AccountType::Newsletter),
        label: r.get(4)?,
        provider: r.get(5)?,
        confidence: u8::try_from(confidence.clamp(0, 100)).unwrap_or(0),
        first_seen: r.get(7)?,
        last_seen: r.get(8)?,
        evidence: BTreeMap::new(),
        breaches: Vec::new(),
        news: Vec::new(),
        recommendation: None,
        status: r.get(9)?,
        signed_in_with: r.get(10)?,
        on_page: None,
    })
}

/// Named connected apps: match key of the app name → provider.
fn connected_apps(tx: &rusqlite::Transaction<'_>) -> Result<BTreeMap<String, String>> {
    let mut stmt = tx.prepare(
        "SELECT label, provider FROM accounts
         WHERE kind = 'third_party_app' AND provider IS NOT NULL AND label IS NOT NULL
         ORDER BY id",
    )?;
    let mut apps = BTreeMap::new();
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (label, provider) = row?;
        if let Some(key) = match_key(&label) {
            apps.entry(key).or_insert(provider);
        }
    }
    Ok(apps)
}

/// The provider a site item's user signed in with, when a connected app has
/// the same name as the site or its domain.
fn signed_in_with(
    apps: &BTreeMap<String, String>,
    site: &str,
    domain: Option<&str>,
) -> Option<String> {
    site_match_keys(site, domain, rules())
        .into_iter()
        .find_map(|key| apps.get(&key).cloned())
}

/// Recompute type (site items), confidence and dates from sightings.
fn refresh_account(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    ts: &str,
    apps: &BTreeMap<String, String>,
) -> Result<()> {
    let (provider, label, site, domain): (Option<String>, Option<String>, String, Option<String>) =
        tx.query_row(
            "SELECT provider, label, site, domain FROM accounts WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let categories: Vec<Category> = {
        let mut stmt =
            tx.prepare("SELECT DISTINCT category FROM sightings WHERE account_id = ?1")?;
        stmt.query_map([id], |r| r.get::<_, String>(0))?
            .filter_map(|c| c.ok().and_then(|c| Category::parse(&c)))
            .collect()
    };
    let (first, last): (Option<String>, Option<String>) = tx.query_row(
        "SELECT MIN(seen_on), MAX(seen_on) FROM sightings WHERE account_id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if provider.is_some() {
        // Alert items keep their type; a named app is stronger evidence.
        let confidence = if label.is_some() {
            NAMED_APP_CONFIDENCE
        } else {
            UNNAMED_ALERT_CONFIDENCE
        };
        tx.execute(
            "UPDATE accounts SET confidence = ?2, first_seen = ?3, last_seen = ?4, updated_at = ?5 WHERE id = ?1",
            params![id, confidence, first, last, ts],
        )?;
    } else {
        let via = signed_in_with(apps, &site, domain.as_deref());
        let mut kind = AccountType::from_categories(&categories);
        let mut confidence = site_confidence(&categories);
        if via.is_some() {
            // Signing in with the provider there created an account,
            // whatever mail the site sends now.
            if kind == AccountType::Newsletter {
                kind = AccountType::Account;
            }
            confidence = confidence.max(NAMED_APP_CONFIDENCE);
        }
        tx.execute(
            "UPDATE accounts SET kind = ?2, confidence = ?3, first_seen = ?4, last_seen = ?5,
               signed_in_with = ?6, updated_at = ?7 WHERE id = ?1",
            params![id, kind.as_str(), confidence, first, last, via, ts],
        )?;
    }
    Ok(())
}

/// Delete all local data in `home`. Returns whether a database existed.
pub fn purge(home: &Path) -> Result<bool> {
    let db = home.join(DB_FILE);
    let existed = db.exists();
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let path = home.join(format!("{DB_FILE}{suffix}"));
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    // Reports saved in the data folder hold the account list too.
    for format in [
        crate::report::Format::Html,
        crate::report::Format::Md,
        crate::report::Format::Json,
    ] {
        let path = crate::report::default_path(home, format);
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        for p in [path, PathBuf::from(tmp)] {
            if p.exists() {
                fs::remove_file(p)?;
            }
        }
    }
    // Remove the folder only if nothing else is in it.
    let _ = fs::remove_dir(home);
    Ok(existed)
}

//! `ingest`: accept data the agent read through its connectors.
//!
//! Input is untrusted. It is size-limited, schema-validated (unknown fields
//! such as `body` or `snippet` are rejected), and then reduced to the minimum:
//! only the site, an email category, a date and a hash of the message id are
//! stored. Subjects and sender addresses are never stored.
//!
//! Only `message_id` and `from` are always sent. A query asks for `subject`
//! (or `date`) when it needs it; a missing date is read from the Gmail id.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::classify::{
    SenderClass, app_site_name, classify_sender, classify_subject, date_from_gmail_id,
    is_alert_sender, match_alert, parse_date, parse_from, provider_domain, registrable_domain,
};
use crate::error::{Error, Result};
use crate::flow::{self, CONSENT_KEY};
use crate::model::{AccountType, account_id, sha256_hex};
use crate::output::ErrorCode;
use crate::pages::PageKind;
use crate::rules::{AlertKind, Category, ExtraField, rules};
use crate::schemas;
use crate::store::{NewSighting, Store};

/// Largest accepted stdin input.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;

/// Ingest kinds the tool accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Gmail headers from the agent's connector.
    GmailHeaders,
    /// Names read on an account page (`pages::ingest_page`).
    Page(PageKind),
}

impl Kind {
    /// Parse a `--kind` value.
    pub fn parse(s: &str) -> Result<Self> {
        if s == "gmail_headers" {
            return Ok(Kind::GmailHeaders);
        }
        PageKind::parse(s).map(Kind::Page).ok_or_else(|| {
            let pages: Vec<&str> = PageKind::ALL.iter().map(|k| k.as_str()).collect();
            Error::coded(
                ErrorCode::UnknownKind,
                format!(
                    "unknown ingest kind '{s}'. Supported: gmail_headers, {}",
                    pages.join(", ")
                ),
            )
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GmailHeaders {
    #[allow(dead_code)]
    schema: String,
    query_id: String,
    items: Vec<Header>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    message_id: String,
    from: String,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    date: Option<String>,
}

impl Header {
    fn has(&self, field: ExtraField) -> bool {
        match field {
            ExtraField::Subject => self.subject.is_some(),
            ExtraField::Date => self.date.is_some(),
        }
    }
}

/// What `ingest` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngestReport {
    /// Query the batch belonged to.
    pub query_id: String,
    /// Headers received.
    pub received: u32,
    /// New sightings stored (duplicates are skipped).
    pub stored: u32,
    /// Messages from personal addresses, ignored.
    pub ignored_personal: u32,
    /// Messages whose sender could not be parsed, ignored.
    pub ignored_unparsed: u32,
    /// Security-alert mail sent without a subject by a search that doesn't
    /// ask for one, ignored (the alert searches cover it).
    pub ignored_no_subject: u32,
    /// Items now known in total.
    pub items_total: u32,
    /// Queries the agent still has to run.
    pub queries_left: u32,
}

fn gmail_validator() -> &'static jsonschema::Validator {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        let doc: serde_json::Value = serde_json::from_str(
            schemas::get("ingest-gmail-headers.v1")
                .expect("schema is registered")
                .json,
        )
        .expect("embedded schema is valid JSON");
        jsonschema::draft202012::new(&doc).expect("embedded schema compiles")
    })
}

/// Ingest Gmail headers from stdin text (page kinds go to
/// `pages::ingest_page`). A leading byte-order mark is ignored: Windows
/// PowerShell 5.1 adds one to text it pipes to a program.
pub fn ingest(store: &Store, kind: Kind, input: &str) -> Result<IngestReport> {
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
    match kind {
        Kind::GmailHeaders => ingest_gmail(store, input),
        Kind::Page(page) => Err(Error::coded(
            ErrorCode::UnknownKind,
            format!("'{}' is a page: use pages::ingest_page", page.as_str()),
        )),
    }
}

fn ingest_gmail(store: &Store, input: &str) -> Result<IngestReport> {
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
    let problems: Vec<String> = gmail_validator()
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
                "input does not match ingest-gmail-headers.v1 (message_id and from are required; only subject and date may be added): {}",
                problems.join("; ")
            ),
        ));
    }
    let batch: GmailHeaders = serde_json::from_value(value).map_err(|_| {
        Error::coded(
            ErrorCode::SchemaViolation,
            "input does not match ingest-gmail-headers.v1",
        )
    })?;

    let r = rules();
    let query = r.query(&batch.query_id).ok_or_else(|| {
        Error::coded(
            ErrorCode::UnknownQuery,
            format!(
                "'{}' is not a query from the tool's query pack",
                batch.query_id
            ),
        )
    })?;
    for &field in &query.also_send {
        if let Some(i) = batch.items.iter().position(|h| !h.has(field)) {
            return Err(Error::coded(
                ErrorCode::SchemaViolation,
                format!(
                    "query '{}' needs '{}' on every item (missing at '/items/{i}')",
                    query.id,
                    field.as_str()
                ),
            ));
        }
    }

    let mut report = IngestReport {
        query_id: batch.query_id.clone(),
        received: u32::try_from(batch.items.len()).unwrap_or(u32::MAX),
        stored: 0,
        ignored_personal: 0,
        ignored_unparsed: 0,
        ignored_no_subject: 0,
        items_total: 0,
        queries_left: 0,
    };

    let today = OffsetDateTime::now_utc().date();
    let mut sightings = Vec::with_capacity(batch.items.len());
    for h in &batch.items {
        let message = Message {
            id: &h.message_id,
            from: &h.from,
            subject: h.subject.as_deref(),
            seen_on: h.date.as_deref().and_then(parse_date),
        };
        // An alert search's mail that no alert rule knows isn't an alert.
        let fallback = match query.category {
            Category::SecurityAlert => Category::Other,
            c => c,
        };
        match sort_message(&message, Some(fallback), today) {
            Sorted::Site(sighting) => sightings.push(*sighting),
            Sorted::Personal => report.ignored_personal += 1,
            Sorted::Unparsed => report.ignored_unparsed += 1,
            Sorted::NoSubject => report.ignored_no_subject += 1,
        }
    }

    report.stored = store.ingest_batch(&batch.query_id, report.received, &sightings)?;
    report.items_total = store.summary()?.total;
    report.queries_left = u32::try_from(flow::pending_queries(store)?.len()).unwrap_or(u32::MAX);
    Ok(report)
}

/// A message's headers, from whoever read them.
pub(crate) struct Message<'a> {
    /// Gmail id.
    pub id: &'a str,
    /// `From` header.
    pub from: &'a str,
    /// Subject, if known.
    pub subject: Option<&'a str>,
    /// Its date, if known (else it is read from the id).
    pub seen_on: Option<time::Date>,
}

/// What a message is about.
pub(crate) enum Sorted {
    /// A site, app or sign-in: what to store about it.
    Site(Box<NewSighting>),
    /// Mail from a person: ignored.
    Personal,
    /// The sender can't be read: ignored.
    Unparsed,
    /// Security-alert mail without a subject: can't be sorted.
    NoSubject,
}

/// The hash a message is known by; its id isn't stored.
pub(crate) fn message_hash(id: &str) -> String {
    sha256_hex(id, 32)
}

/// Sort one message by its headers. `fallback` is its category when the
/// subject says nothing.
pub(crate) fn sort_message(
    message: &Message<'_>,
    fallback: Option<Category>,
    today: time::Date,
) -> Sorted {
    let r = rules();
    let Some(sender) = parse_from(message.from) else {
        return Sorted::Unparsed;
    };
    let subject = message.subject;
    if subject.is_none() && is_alert_sender(&sender, r) {
        return Sorted::NoSubject;
    }
    let seen_on = message
        .seen_on
        .or_else(|| date_from_gmail_id(message.id, today))
        .map(|d| d.to_string());
    let message_hash = message_hash(message.id);
    let sender_domain = registrable_domain(&sender.host);

    if let Some(alert) = subject.and_then(|s| match_alert(&sender, s, r)) {
        let kind = match alert.kind {
            AlertKind::ThirdPartyApp => AccountType::ThirdPartyApp,
            AlertKind::SignIn => AccountType::SignIn,
        };
        let provider_name = if alert.provider == "microsoft" {
            "Microsoft"
        } else {
            "Google"
        };
        let site = match (&alert.label, kind) {
            (Some(label), AccountType::SignIn) => format!("{provider_name} sign-in: {label}"),
            (Some(label), _) => app_site_name(label, r),
            (None, AccountType::SignIn) => format!("{provider_name} sign-ins"),
            (None, _) => format!("{provider_name} connected apps (review)"),
        };
        let key = format!(
            "alert|{}|{}|{}",
            alert.provider,
            kind.as_str(),
            alert.label.as_deref().unwrap_or("").to_lowercase()
        );
        return Sorted::Site(Box::new(NewSighting {
            account_id: account_id(&key),
            site,
            domain: Some(provider_domain(&alert.provider).to_string()),
            kind,
            label: alert.label,
            provider: Some(alert.provider),
            category: Category::SecurityAlert,
            seen_on,
            sender_domain,
            message_hash,
        }));
    }

    // A service with its own item (Google One): all its mail counts as
    // the service's category, whatever search found it (D122). The
    // address only picks the item; it isn't stored.
    let address = format!("{}@{}", sender.local, sender.host);
    if let Some(service) = r.senders.services.get(&address) {
        let domain = r
            .senders
            .aliases
            .get(&sender_domain)
            .cloned()
            .unwrap_or_else(|| sender_domain.clone());
        let key = format!("site|{domain}|service|{}", service.site.to_lowercase());
        return Sorted::Site(Box::new(NewSighting {
            account_id: account_id(&key),
            site: service.site.clone(),
            domain: Some(domain),
            kind: AccountType::from_categories(&[service.category]),
            label: None,
            provider: None,
            category: service.category,
            seen_on,
            sender_domain,
            message_hash,
        }));
    }

    let (key, mut site, domain) = match classify_sender(&sender, r) {
        SenderClass::Personal => {
            return Sorted::Personal;
        }
        SenderClass::Site {
            domain: Some(d),
            site,
        } => (format!("site|{d}"), site, Some(d)),
        SenderClass::Site { domain: None, site } => {
            (format!("site|relay:{}", site.to_lowercase()), site, None)
        }
        SenderClass::Publication {
            platform,
            key,
            site,
        } => (format!("site|{platform}|{key}"), site, Some(platform)),
    };
    // The searched mailbox's own provider: mail from its services is the
    // user's own account, and the name says so (D122).
    if let Some(m) = &r.senders.mailbox
        && key == format!("site|{}", m.domain)
    {
        site.clone_from(&m.site);
    }
    // Without a fallback (the tool's own scan of the whole inbox), mail that
    // shows no sign of coming from a service is someone's, not a site's.
    let Some(category) = subject.and_then(|s| classify_subject(s, r)).or(fallback) else {
        return Sorted::Personal;
    };
    Sorted::Site(Box::new(NewSighting {
        account_id: account_id(&key),
        site,
        domain,
        kind: AccountType::from_categories(&[category]),
        label: None,
        provider: None,
        category,
        seen_on,
        sender_domain,
        message_hash,
    }))
}

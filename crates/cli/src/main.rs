//! `accountsweep` command-line tool.
//!
//! Three output modes:
//! - human (default): readable text,
//! - `--json`: one `envelope.v1` line with full data,
//! - `--agent`: one compact line, capped at 2 KB (`next --agent` prints a `next.v1` instruction).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use accountsweep_core::flow::{self, Instruction, Step};
use accountsweep_core::gmail_auth::{self, Connection, OAuthClient};
use accountsweep_core::gmail_scan::{self, Extent};
use accountsweep_core::hibp;
use accountsweep_core::ingest::{self, Kind};
use accountsweep_core::model::{Account, Breach};
use accountsweep_core::net::Https;
use accountsweep_core::news;
use accountsweep_core::output::{AGENT_OUTPUT_LIMIT, Envelope, ErrorCode};
use accountsweep_core::pages;
use accountsweep_core::recipes;
use accountsweep_core::recommend::{self, Action, Advice};
use accountsweep_core::report;
use accountsweep_core::secrets::Keychain;
use accountsweep_core::store::{self, Store};
use accountsweep_core::{Error, schemas};
use clap::{Parser, Subcommand};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "accountsweep",
    version,
    about = "Find the accounts tied to your email, check them for breaches, and act only on what you approve.",
    long_about = None
)]
struct Cli {
    /// Print one machine-readable JSON envelope (envelope.v1) on stdout.
    #[arg(long, global = true)]
    json: bool,

    /// Compact JSON for AI agents (size-capped). `next --agent` prints a next.v1 instruction.
    #[arg(long, global = true, conflicts_with = "json")]
    agent: bool,

    /// Data folder (default: your local app-data folder; or set ACCOUNTSWEEP_HOME).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show what to do next (the workflow). Agents: `next --agent`.
    Next,
    /// Record the user's answer to a question the tool asked.
    Answer {
        /// Question key, e.g. `consent`.
        key: String,
        /// The answer, e.g. `yes`, or `gmail` for sources.
        value: String,
    },
    /// Skip a step: `gmail` (no Gmail connector), `breaches` (the breach
    /// catalog can't be downloaded) or `browser` (the agent has no browser
    /// tools: you do each approved step yourself, guided).
    Skip {
        /// Step to skip: `gmail`, `breaches` or `browser`.
        source: String,
    },
    /// Record what happened to an approved step: `done_user_confirmed`,
    /// `handed_to_user`, `failed` or `skipped` (`done_verified` is the
    /// tool's own, after checking the page).
    Mark {
        /// Item id (from the step).
        item: String,
        /// What happened.
        result: String,
        /// Why the step stopped (with handed_to_user or failed), e.g.
        /// `sign_in`, `two_factor`, `button_missing`.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Read data the agent collected (JSON on stdin).
    Ingest {
        /// What the input is: `gmail_headers`, or an account page
        /// (`google_connections`, `google_devices`, `microsoft_apps`,
        /// `microsoft_devices`).
        #[arg(long)]
        kind: String,
        /// For a page read that checks revokes: each item (from the step).
        #[arg(long)]
        verify: Vec<String>,
    },
    /// Advanced: connect AccountSweep to your Gmail directly, so no email
    /// passes through an AI agent (see docs/advanced/gmail-oauth.md).
    Auth {
        #[command(subcommand)]
        action: AuthCmd,
    },
    /// Advanced: scan your inbox with the tool's own connection.
    Scan {
        #[command(subcommand)]
        source: ScanCmd,
    },
    /// Check what was found against Have I Been Pwned's public list of
    /// breaches (downloaded at most once a day; nothing about you is sent).
    Breaches,
    /// Search recent security news about the sites found. Not part of the
    /// sweep: it sends only the sites' names to GDELT, a public news index,
    /// so it runs only after `accountsweep answer news yes`. Does a few
    /// sites per run; run it again while sites are left.
    News,
    /// List what was found.
    List {
        /// Show at most this many items (agent mode defaults to 20 and may
        /// show fewer to stay small; follow `next_page` for the rest).
        #[arg(long)]
        limit: Option<usize>,
        /// Skip this many items first (for paging).
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Show one item in detail.
    Show {
        /// Item id (from `list`).
        id: String,
    },
    /// Say what AccountSweep suggests for one item, and why.
    Explain {
        /// Item id (from `list`).
        id: String,
    },
    /// Choose what to do from the review list, in your own words
    /// ("1 logout, 5 6 revoke"). You confirm the read-back before anything
    /// is approved.
    Approve {
        /// Your reply to the review list, word for word.
        #[arg(
            long,
            allow_hyphen_values = true,
            requires = "list",
            conflicts_with = "reset"
        )]
        chat: Option<String>,
        /// The list the reply is about (given with the review list).
        #[arg(long, value_name = "TOKEN")]
        list: Option<String>,
        /// Forget every choice and show the review again.
        #[arg(long)]
        reset: bool,
    },
    /// Save a report of what was found, your plan and next steps. By
    /// default a web page in the data folder (it stays on this computer).
    Report {
        /// `html` (default), `md` or `json`. In human mode, `md` and `json`
        /// print to the terminal unless --out is given.
        #[arg(long, default_value = "html")]
        format: String,
        /// Save to this file instead (it holds your account list: keep it
        /// private).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Show the audit log: what you decided and what was done. Entries
    /// can't be changed, and each one is chained to the one before it by a
    /// hash, so `--verify` can tell whether anything was altered.
    Log {
        /// Check the whole chain instead of listing entries.
        #[arg(long)]
        verify: bool,
        /// Show at most this many of the newest entries.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show your Basic-mode consent, or reset it.
    Consent {
        /// Forget your answer; the tool will ask again before anything is read.
        #[arg(long)]
        reset: bool,
    },
    /// Delete all local AccountSweep data, and the Gmail connection if you
    /// set one up.
    Purge {
        /// Confirm deletion.
        #[arg(long)]
        yes: bool,
    },
    /// Inspect the JSON Schemas that define the tool ↔ agent contract.
    Schemas {
        #[command(subcommand)]
        action: SchemasCmd,
    },
    /// The site recipes: where each site's security page is and what to do
    /// there.
    Recipes {
        #[command(subcommand)]
        action: RecipesCmd,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCmd {
    /// Sign in to Google in your browser. Only headers can be read (sender,
    /// subject, date), never the text of an email.
    Gmail {
        /// The JSON file of your own Google OAuth client (type "Desktop
        /// app"). Needed the first time only.
        #[arg(long, value_name = "FILE")]
        client: Option<PathBuf>,
    },
    /// Check whether the connection works.
    Status,
    /// Remove the connection, here and at Google. What was found stays.
    Revoke,
}

#[derive(Debug, Subcommand)]
enum ScanCmd {
    /// Read the sender and subject of your emails, newest first. Stop it at
    /// any time (Ctrl+C) and run it again to go on; later runs read only new
    /// mail.
    Gmail {
        /// Only emails from this day on (YYYY-MM-DD).
        #[arg(long, value_name = "DATE")]
        since: Option<String>,
        /// Only the newest N emails. With --agent, 3000 unless given, in
        /// runs of 90 seconds.
        #[arg(long, value_name = "N")]
        max: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
enum RecipesCmd {
    /// List the recipes built into this version.
    List,
    /// Show one recipe in full.
    Show {
        /// Recipe id, e.g. `dropbox`.
        id: String,
    },
    /// Check a recipe file you wrote (its file name is its id).
    Validate {
        /// Path to the `.toml` file.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SchemasCmd {
    /// List the embedded schemas.
    List,
    /// Print one schema document.
    Show {
        /// Schema name, e.g. `next.v1`.
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Human,
    Json,
    Agent,
}

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Command::Next => "next",
            Command::Answer { .. } => "answer",
            Command::Skip { .. } => "skip",
            Command::Mark { .. } => "mark",
            Command::Ingest { .. } => "ingest",
            Command::Auth {
                action: AuthCmd::Gmail { .. },
            } => "auth gmail",
            Command::Auth {
                action: AuthCmd::Status,
            } => "auth status",
            Command::Auth {
                action: AuthCmd::Revoke,
            } => "auth revoke",
            Command::Scan { .. } => "scan gmail",
            Command::Breaches => "breaches",
            Command::News => "news",
            Command::List { .. } => "list",
            Command::Show { .. } => "show",
            Command::Explain { .. } => "explain",
            Command::Approve { .. } => "approve",
            Command::Report { .. } => "report",
            Command::Log { .. } => "log",
            Command::Consent { .. } => "consent",
            Command::Purge { .. } => "purge",
            Command::Schemas {
                action: SchemasCmd::List,
            } => "schemas list",
            Command::Schemas {
                action: SchemasCmd::Show { .. },
            } => "schemas show",
            Command::Recipes {
                action: RecipesCmd::List,
            } => "recipes list",
            Command::Recipes {
                action: RecipesCmd::Show { .. },
            } => "recipes show",
            Command::Recipes {
                action: RecipesCmd::Validate { .. },
            } => "recipes validate",
        }
    }
}

/// What a command produced: human text plus machine data.
struct Output {
    human: String,
    json: serde_json::Value,
    agent: serde_json::Value,
}

impl Output {
    fn same<T: Serialize>(human: impl Into<String>, data: &T) -> Result<Self, Error> {
        let value = to_value(data)?;
        Ok(Output {
            human: human.into(),
            json: value.clone(),
            agent: value,
        })
    }
}

fn to_value<T: Serialize>(data: &T) -> Result<serde_json::Value, Error> {
    serde_json::to_value(data).map_err(|e| Error::coded(ErrorCode::Internal, e.to_string()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mode = if cli.agent {
        Mode::Agent
    } else if cli.json {
        Mode::Json
    } else {
        Mode::Human
    };
    let name = cli.command.name();

    // `next` in machine modes prints the instruction itself, not an envelope.
    if matches!(cli.command, Command::Next) && mode != Mode::Human {
        return match open_store(&cli).and_then(|s| flow::next(&s)) {
            Ok(instruction) => {
                print_line(&serde_json::to_string(&instruction).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => fail(mode, name, &e),
        };
    }

    match run(&cli, mode) {
        Ok(out) => {
            match mode {
                Mode::Human => {
                    let mut stdout = std::io::stdout().lock();
                    let _ = stdout.write_all(out.human.as_bytes());
                    if !out.human.ends_with('\n') {
                        let _ = stdout.write_all(b"\n");
                    }
                }
                Mode::Json => print_envelope(&Envelope::ok(name, out.json)),
                Mode::Agent => print_envelope(&Envelope::ok(name, out.agent)),
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(mode, name, &e),
    }
}

fn fail(mode: Mode, name: &str, e: &Error) -> ExitCode {
    match mode {
        Mode::Human => eprintln!("error: {e}"),
        Mode::Json | Mode::Agent => {
            print_envelope(&Envelope::<()>::err(name, e.code(), e.to_string()))
        }
    }
    ExitCode::FAILURE
}

fn print_line(line: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
}

fn print_envelope<T: Serialize>(env: &Envelope<T>) {
    match env.to_json() {
        Ok(line) => print_line(&line),
        Err(e) => print_line(&format!(
            r#"{{"schema":"accountsweep.envelope.v1","command":"internal","ok":false,"error":{{"code":"INTERNAL","message":"failed to serialize output: {}"}},"warnings":[]}}"#,
            e.to_string().replace('"', "'")
        )),
    }
}

fn home(cli: &Cli) -> Result<PathBuf, Error> {
    cli.home
        .clone()
        .or_else(|| std::env::var_os("ACCOUNTSWEEP_HOME").map(PathBuf::from))
        .or_else(store::default_home)
        .ok_or_else(|| {
            Error::coded(
                ErrorCode::Internal,
                "could not find a data folder; pass --home <DIR>",
            )
        })
}

fn open_store(cli: &Cli) -> Result<Store, Error> {
    Store::open(&home(cli)?)
}

#[derive(Serialize)]
struct Recorded<'a> {
    recorded: &'a str,
    next: &'a str,
}

#[derive(Serialize)]
struct CompactItem<'a> {
    id: &'a str,
    site: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    conf: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen: Option<&'a str>,
    /// Known breaches of the site (Have I Been Pwned).
    #[serde(skip_serializing_if = "is_zero")]
    breaches: usize,
    /// Suggested action (`explain <id>` says why).
    #[serde(skip_serializing_if = "Option::is_none")]
    rec: Option<&'a str>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct CompactList<'a> {
    total: usize,
    offset: usize,
    shown: usize,
    /// Items after this page.
    more: usize,
    items: Vec<CompactItem<'a>>,
    /// Command (argv) that prints the next page, when `more` > 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_page: Option<Vec<String>>,
}

fn run(cli: &Cli, mode: Mode) -> Result<Output, Error> {
    match &cli.command {
        Command::Next => {
            let store = open_store(cli)?;
            let i = flow::next(&store)?;
            Ok(Output {
                human: human_instruction(&i),
                json: to_value(&i)?,
                agent: to_value(&i)?,
            })
        }
        Command::Answer { key, value } => {
            let store = open_store(cli)?;
            flow::answer(&store, key, value)?;
            Output::same(
                format!("Recorded '{key}'. Run `accountsweep next` to continue."),
                &Recorded {
                    recorded: key,
                    next: "accountsweep next --agent",
                },
            )
        }
        Command::Skip { source } => {
            let store = open_store(cli)?;
            flow::skip(&store, source)?;
            Output::same(
                format!("Skipped {source}. Run `accountsweep next` to continue."),
                &Recorded {
                    recorded: "skip",
                    next: "accountsweep next --agent",
                },
            )
        }
        Command::Mark {
            item,
            result,
            reason,
        } => {
            let store = open_store(cli)?;
            let marked = flow::mark(
                &store,
                item,
                result,
                reason.as_deref(),
                time::OffsetDateTime::now_utc(),
            )?;
            #[derive(Serialize)]
            struct MarkedOut<'a> {
                #[serde(flatten)]
                marked: &'a flow::Marked,
                next: &'a str,
            }
            let mut human = format!(
                "Recorded: {} → {}{}. Run `accountsweep next` to continue.",
                marked.item,
                marked.result,
                marked
                    .reason
                    .as_deref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            );
            if let Some(note) = marked.note {
                human.push_str(&format!("\nNote: {note}"));
            }
            Output::same(
                human,
                &MarkedOut {
                    marked: &marked,
                    next: "accountsweep next --agent",
                },
            )
        }
        Command::Ingest { kind, verify } => {
            let page = match Kind::parse(kind)? {
                Kind::Page(page) => page,
                Kind::GmailHeaders if !verify.is_empty() => {
                    return Err(Error::coded(
                        ErrorCode::InvalidAnswer,
                        "--verify goes only with an account page kind",
                    ));
                }
                gmail => {
                    let store = open_store(cli)?;
                    let input = read_stdin_limited()?;
                    let report = ingest::ingest(&store, gmail, &input)?;
                    return Output::same(
                        format!(
                            "Stored {} new of {} received (ignored: {} personal, {} unreadable, {} alerts without subject). {} items in total; {} searches left.",
                            report.stored,
                            report.received,
                            report.ignored_personal,
                            report.ignored_unparsed,
                            report.ignored_no_subject,
                            report.items_total,
                            report.queries_left
                        ),
                        &report,
                    );
                }
            };
            let store = open_store(cli)?;
            let input = read_stdin_limited()?;
            let report = pages::ingest_page(
                &store,
                page,
                &input,
                verify,
                time::OffsetDateTime::now_utc(),
            )?;
            let mut human = format!(
                "Page {}: {}; {} listed, {} new.",
                page.as_str(),
                report.status.as_str(),
                report.listed,
                report.new_items
            );
            for say in report
                .say
                .iter()
                .chain(report.verified.iter().map(|v| &v.say))
            {
                human.push_str(&format!(
                    "
{say}"
                ));
            }
            Output::same(human, &report)
        }
        Command::Auth { action } => {
            let home = home(cli)?;
            let store = Store::open(&home)?;
            let secrets = Keychain::new(&home);
            match action {
                AuthCmd::Gmail { client } => auth_gmail(&store, &secrets, client.as_deref(), mode),
                AuthCmd::Status => auth_status(&store, &secrets, mode),
                AuthCmd::Revoke => auth_revoke(&store, &secrets),
            }
        }
        Command::Scan {
            source: ScanCmd::Gmail { since, max },
        } => {
            let home = home(cli)?;
            let store = Store::open(&home)?;
            scan_gmail(&store, &Keychain::new(&home), since.as_deref(), *max, mode)
        }
        Command::Breaches => {
            let store = open_store(cli)?;
            let report = hibp::check(&store, &Https::new()?, time::OffsetDateTime::now_utc())?;
            let c = &report.counts;
            let mut human = format!(
                "Checked {} sites against the breach catalog from {}: {} with a known breach, {} couldn't be checked (site unknown).",
                c.checked, report.catalog_date, c.breached, c.not_checked
            );
            for w in &report.warnings {
                human.push_str(&format!("\nNote: {w}"));
            }
            human.push_str(&format!(
                "\nRun `accountsweep list` to see them. {}",
                hibp::ATTRIBUTION
            ));
            Output::same(human, &report)
        }
        Command::News => {
            let store = open_store(cli)?;
            if store.answer(flow::NEWS_KEY)?.as_deref() != Some("yes") {
                return Err(Error::coded(
                    ErrorCode::ConsentRequired,
                    "the news check sends the names of the sites found to GDELT, a public news index, so it runs only after the user agreed: `accountsweep answer news yes`",
                ));
            }
            let report = news::run(&store, &Https::new()?, &news::SystemClock)?;
            let mut human = format!(
                "Searched recent news for {} sites: {} named in security news, {} couldn't be searched, {} left.",
                report.searched,
                report.with_news,
                report.failed + report.skipped,
                report.left
            );
            for w in &report.warnings {
                human.push_str(&format!("\nNote: {w}"));
            }
            if report.left > 0 {
                human.push_str("\nRun `accountsweep news` again for the rest.");
            }
            human.push_str(&format!("\n{}", news::ATTRIBUTION));
            Output::same(human, &report)
        }
        Command::List { limit, offset } => {
            let accounts = recommended_accounts(&open_store(cli)?)?;
            list_output(&accounts, *limit, *offset, mode)
        }
        Command::Show { id } => {
            let account = recommended_account(&open_store(cli)?, id)?;
            Output::same(human_account(&account), &account)
        }
        Command::Explain { id } => {
            let account = recommended_account(&open_store(cli)?, id)?;
            let r = account.recommendation.as_ref().ok_or_else(|| {
                Error::coded(ErrorCode::Internal, "no recommendation rule matched")
            })?;
            #[derive(Serialize)]
            struct Explained<'a> {
                id: &'a str,
                site: &'a str,
                rec: Action,
                code: &'a str,
                say: &'a str,
                #[serde(skip_serializing_if = "<[Advice]>::is_empty")]
                advice: &'a [Advice],
            }
            Output::same(
                format!(
                    "{} ({})\nSuggested: {}. {}\n(reason code {})",
                    account.site,
                    account.id,
                    action_label(r.action),
                    r.say,
                    r.code
                ),
                &Explained {
                    id: &account.id,
                    site: &account.site,
                    rec: r.action,
                    code: &r.code,
                    say: &r.say,
                    advice: &r.advice,
                },
            )
        }
        Command::Approve { chat, list, reset } => {
            let store = open_store(cli)?;
            if *reset {
                flow::reset_review(&store)?;
                return Output::same(
                    "Every choice was forgotten. Run `accountsweep next` to see the review list again.",
                    &Recorded {
                        recorded: "reset",
                        next: "accountsweep next --agent",
                    },
                );
            }
            let (Some(chat), Some(list)) = (chat, list) else {
                return Err(Error::coded(
                    ErrorCode::Usage,
                    "give the reply with --chat \"<reply>\" and the list it answers with --list <token> (both come with the review list from `accountsweep next`), or use --reset",
                ));
            };
            let outcome = flow::approve_chat(&store, list, chat, time::OffsetDateTime::now_utc())?;
            let human = match &outcome {
                flow::ChatOutcome::Page { from } => {
                    format!("Run `accountsweep next` to see the list from item {from}.")
                }
                flow::ChatOutcome::Nothing => {
                    "Nothing will change. Run `accountsweep next` for the summary.".to_string()
                }
                flow::ChatOutcome::Selected { read_back, .. } => format!(
                    "{read_back}\nTo approve, run `accountsweep answer approve_confirm yes` (or `no` to choose again)."
                ),
            };
            #[derive(Serialize)]
            struct Chosen<'a> {
                #[serde(flatten)]
                outcome: &'a flow::ChatOutcome,
                next: &'a str,
            }
            Output::same(
                human,
                &Chosen {
                    outcome: &outcome,
                    next: "accountsweep next --agent",
                },
            )
        }
        Command::Report { format, out } => {
            let format = report::Format::parse(format).ok_or_else(|| {
                Error::coded(
                    ErrorCode::Usage,
                    format!("unknown report format '{format}'; use html, md or json"),
                )
            })?;
            let home = home(cli)?;
            let store = Store::open(&home)?;
            let now = time::OffsetDateTime::now_utc();
            let built = report::build(&store, now)?;
            let content = report::render(&built, format)?;
            // Machine modes never print the report itself: it holds the
            // account list, which stays out of the agent's context.
            let path = match out {
                Some(path) => Some(path.clone()),
                None if format == report::Format::Html || mode != Mode::Human => {
                    Some(report::default_path(&home, format))
                }
                None => None,
            };
            let Some(path) = path else {
                return Ok(Output {
                    human: content,
                    json: serde_json::Value::Null,
                    agent: serde_json::Value::Null,
                });
            };
            if path.is_dir() {
                return Err(Error::coded(
                    ErrorCode::Usage,
                    format!("{} is a folder; give a file name", path.display()),
                ));
            }
            report::save(&path, &content)?;
            report::record_saved(&store, &path, now)?;
            let in_data_folder = out.is_none();
            #[derive(Serialize)]
            struct Saved<'a> {
                path: String,
                format: &'a str,
                items: usize,
                plan: report::PlanStatus,
                next_steps: usize,
                next: &'a str,
            }
            let saved = Saved {
                path: path.display().to_string(),
                format: format.extension(),
                items: built.items.len(),
                plan: built.plan.status,
                next_steps: built.next_steps.len(),
                next: "accountsweep next --agent",
            };
            let human = if in_data_folder {
                format!(
                    "Report saved: {}\nOpen it in your browser. It stays on this computer; `accountsweep purge` deletes it with the rest of your data.",
                    saved.path
                )
            } else {
                format!(
                    "Report saved: {}\nIt holds your account list: keep it private, and delete it when you no longer need it.",
                    saved.path
                )
            };
            Output::same(human, &saved)
        }
        Command::Log { verify, limit } => {
            let store = open_store(cli)?;
            if *verify {
                let v = store.verify_audit_log()?;
                if !v.intact {
                    return Err(Error::coded(
                        ErrorCode::AuditLogBroken,
                        format!(
                            "the audit log failed its check: {}",
                            v.problem.as_deref().unwrap_or("unknown problem")
                        ),
                    ));
                }
                return Output::same(
                    format!(
                        "The audit log is intact: {} entr{}, every hash checks out.",
                        v.entries,
                        if v.entries == 1 { "y" } else { "ies" }
                    ),
                    &v,
                );
            }
            log_output(&store, *limit, mode)
        }
        Command::Consent { reset } => {
            let store = open_store(cli)?;
            if *reset {
                flow::withdraw_consent(&store)?;
            }
            let c = flow::consent(&store)?;
            let at = store.answered_at(c.key)?;
            #[derive(Serialize)]
            struct ConsentStatus<'a> {
                consent: Option<&'a str>,
                answered_at: Option<&'a str>,
                text: &'a str,
            }
            let status = ConsentStatus {
                consent: c.answer.as_deref(),
                answered_at: at.as_deref(),
                text: c.text,
            };
            let human = match (c.answer.as_deref(), at.as_deref()) {
                (Some(v), Some(t)) => {
                    format!("Consent: {v} (recorded {t})\n\n{}", c.text)
                }
                _ => format!(
                    "Consent: not given. The tool will ask before anything is read.\n\n{}",
                    c.text
                ),
            };
            Output::same(human, &status)
        }
        Command::Purge { yes } => {
            if !yes {
                return Err(Error::coded(
                    ErrorCode::Usage,
                    "this deletes all local AccountSweep data; run `accountsweep purge --yes` to confirm",
                ));
            }
            let home = home(cli)?;
            let warning = forget_gmail(&home)?;
            let deleted = store::purge(&home)?;
            #[derive(Serialize)]
            struct Purged {
                deleted: bool,
                #[serde(skip_serializing_if = "Option::is_none")]
                warning: Option<String>,
            }
            let mut human = if deleted {
                "All local AccountSweep data was deleted."
            } else {
                "There was no local AccountSweep data to delete."
            }
            .to_string();
            if let Some(w) = &warning {
                human.push_str(&format!("\nNote: {w}"));
            }
            Output::same(human, &Purged { deleted, warning })
        }
        Command::Schemas {
            action: SchemasCmd::List,
        } => {
            #[derive(Serialize)]
            struct SchemaInfo {
                name: &'static str,
                id: &'static str,
                summary: &'static str,
            }
            let list: Vec<SchemaInfo> = schemas::ALL
                .iter()
                .map(|s| SchemaInfo {
                    name: s.name,
                    id: s.id,
                    summary: s.summary,
                })
                .collect();
            let human = list
                .iter()
                .map(|s| format!("{:<26} {}", s.name, s.summary))
                .collect::<Vec<_>>()
                .join("\n");
            Output::same(human, &list)
        }
        Command::Schemas {
            action: SchemasCmd::Show { name },
        } => {
            let schema = schemas::get(name).ok_or_else(|| {
                let known: Vec<&str> = schemas::ALL.iter().map(|s| s.name).collect();
                Error::coded(
                    ErrorCode::UnknownSchema,
                    format!("unknown schema '{name}'. Known: {}", known.join(", ")),
                )
            })?;
            let doc: serde_json::Value = serde_json::from_str(schema.json)
                .map_err(|e| Error::coded(ErrorCode::Internal, e.to_string()))?;
            Output::same(schema.json, &doc)
        }
        Command::Recipes {
            action: RecipesCmd::List,
        } => {
            let all = recipes::recipes();
            let summaries: Vec<RecipeSummary<'_>> = all.iter().map(RecipeSummary::of).collect();
            let human = all
                .iter()
                .map(|r| {
                    format!(
                        "{:<20} {:<42} {:<9} {}",
                        r.id,
                        r.name,
                        status_label(r.status),
                        r.actions.keys().cloned().collect::<Vec<_>>().join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Output::same(human, &summaries)
        }
        Command::Recipes {
            action: RecipesCmd::Show { id },
        } => {
            let r = recipes::get(id).ok_or_else(|| {
                let known: Vec<&str> = recipes::recipes().iter().map(|r| r.id.as_str()).collect();
                Error::coded(
                    ErrorCode::NotFound,
                    format!("no recipe '{id}'. Known: {}", known.join(", ")),
                )
            })?;
            Ok(Output {
                human: human_recipe(r),
                json: to_value(r)?,
                agent: to_value(&RecipeSummary::of(r))?,
            })
        }
        Command::Recipes {
            action: RecipesCmd::Validate { file },
        } => {
            let id = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let bytes = std::fs::read(file).map_err(|e| {
                Error::coded(
                    ErrorCode::NotFound,
                    format!("can't read {}: {e}", file.display()),
                )
            })?;
            if bytes.len() > recipes::MAX_RECIPE_BYTES {
                return Err(Error::coded(
                    ErrorCode::InputTooLarge,
                    format!(
                        "a recipe file is at most {} KB",
                        recipes::MAX_RECIPE_BYTES / 1024
                    ),
                ));
            }
            let text = String::from_utf8(bytes)
                .map_err(|_| Error::coded(ErrorCode::SchemaViolation, "not UTF-8 text"))?;
            let r = recipes::parse(&id, &text)
                .map_err(|e| Error::coded(ErrorCode::SchemaViolation, e))?;
            Output::same(
                format!(
                    "{}.toml is a valid recipe: {} ({}), actions: {}.",
                    r.id,
                    r.name,
                    status_label(r.status),
                    r.actions.keys().cloned().collect::<Vec<_>>().join(", ")
                ),
                &RecipeSummary::of(&r),
            )
        }
    }
}

/// `purge`: remove the Gmail sign-in first. Returns what the user still has
/// to do, if anything; a locked keychain doesn't stop the purge.
fn forget_gmail(home: &Path) -> Result<Option<String>, Error> {
    let secrets = Keychain::new(home);
    if !secrets.in_use() {
        return Ok(None);
    }
    match gmail_auth::forget(&secrets, &Https::new()?) {
        Ok(confirmed) => {
            secrets.remove_id()?;
            Ok((!confirmed).then(not_confirmed))
        }
        Err(e) => Ok(Some(format!(
            "the Gmail sign-in could not be deleted: {e}. Unlock the keychain and run `accountsweep purge --yes` again, and remove AccountSweep's access at {}",
            gmail_auth::CONNECTIONS_URL
        ))),
    }
}

fn not_confirmed() -> String {
    format!(
        "the sign-in was deleted from this computer, but Google couldn't be told. Remove AccountSweep's access yourself at {}",
        gmail_auth::CONNECTIONS_URL
    )
}

/// `auth gmail`: sign in with the browser. For the user's own terminal only.
fn auth_gmail(
    store: &Store,
    secrets: &Keychain,
    client: Option<&Path>,
    mode: Mode,
) -> Result<Output, Error> {
    if mode == Mode::Agent {
        return Err(Error::coded(
            ErrorCode::Usage,
            "the user runs `accountsweep auth gmail` in their own terminal: ask them to",
        ));
    }
    let oauth = match client {
        Some(file) => {
            let unreadable = |e: std::io::Error| {
                Error::coded(
                    ErrorCode::NotFound,
                    format!("can't read {}: {e}", file.display()),
                )
            };
            let limit = u64::try_from(gmail_auth::MAX_CLIENT_FILE_BYTES + 1).unwrap_or(u64::MAX);
            let mut json = Zeroizing::new(Vec::new());
            std::fs::File::open(file)
                .and_then(|f| f.take(limit).read_to_end(&mut json))
                .map_err(unreadable)?;
            if json.len() > gmail_auth::MAX_CLIENT_FILE_BYTES {
                return Err(Error::coded(
                    ErrorCode::InputTooLarge,
                    "that file is too big to be an OAuth client file",
                ));
            }
            OAuthClient::from_file(&json)?
        }
        None => gmail_auth::stored_client(secrets)?.ok_or_else(|| {
            Error::coded(
                ErrorCode::Usage,
                "the first time, give the JSON file of your Google OAuth client: `accountsweep auth gmail --client <file>`. How to create one: https://github.com/Iioneua/AccountSweep/blob/main/docs/advanced/gmail-oauth.md",
            )
        })?,
    };
    let http = Https::new()?;
    gmail_auth::sign_in(
        store,
        secrets,
        &http,
        &oauth,
        &mut |url| {
            eprintln!(
                "Opening Google in your browser. If it doesn't open, copy this address into it:\n\n{url}\n\nWaiting for you to sign in (up to 5 minutes; Ctrl+C to stop)..."
            );
            // No browser to open: the address above is enough.
            let _ = open::that_detached(url);
            Ok(())
        },
        &|| false,
    )?;
    #[derive(Serialize)]
    struct SignedIn {
        connected: bool,
    }
    let mut human = match gmail_scan::mailbox_address(store, secrets, &http, &news::SystemClock) {
        Ok(address) => format!("Connected to {address}."),
        Err(e) => format!("Signed in, but the mailbox can't be read yet: {e}."),
    };
    human.push_str(" The sign-in is kept in your system keychain.");
    if client.is_some() {
        human.push_str(" You can delete the JSON file now.");
    }
    human.push_str(
        "\nRun `accountsweep scan gmail` to scan your inbox, or ask your AI agent to continue the sweep.",
    );
    Output::same(human, &SignedIn { connected: true })
}

/// `auth status`: ask Google whether the sign-in still works.
fn auth_status(store: &Store, secrets: &Keychain, mode: Mode) -> Result<Output, Error> {
    #[derive(Serialize)]
    struct Status {
        /// `none`, `connected` or `ended`.
        gmail: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        scanned: bool,
    }
    let mut address = None;
    if gmail_auth::connection(store)? != Connection::None {
        let http = Https::new()?;
        let checked = if mode == Mode::Human {
            gmail_scan::mailbox_address(store, secrets, &http, &news::SystemClock)
                .map(|a| address = Some(a))
        } else {
            gmail_auth::access_token(store, secrets, &http).map(|_| ())
        };
        match checked {
            Err(e) if e.code() != ErrorCode::SignInRequired => return Err(e),
            _ => {}
        }
    }
    let (gmail, human) = match gmail_auth::connection(store)? {
        Connection::None => (
            "none",
            "Gmail isn't connected. That's only needed if you want no email to pass through your AI agent.".to_string(),
        ),
        Connection::Connected => (
            "connected",
            format!(
                "Gmail is connected{}.",
                address.map(|a| format!(" ({a})")).unwrap_or_default()
            ),
        ),
        Connection::Ended => (
            "ended",
            "Your Gmail sign-in has ended. Run `accountsweep auth gmail` to sign in again.".to_string(),
        ),
    };
    Output::same(
        human,
        &Status {
            gmail,
            since: gmail_auth::connected_at(store)?,
            scanned: gmail_scan::finished(store)?,
        },
    )
}

/// `auth revoke`: remove the sign-in, keep what was found.
fn auth_revoke(store: &Store, secrets: &Keychain) -> Result<Output, Error> {
    let confirmed = gmail_auth::disconnect(store, secrets, &Https::new()?)?;
    secrets.remove_id()?;
    #[derive(Serialize)]
    struct Revoked {
        connected: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
    }
    let warning = (!confirmed).then(not_confirmed);
    Output::same(
        match &warning {
            Some(w) => format!("Gmail is disconnected. Note: {w}"),
            None => "Gmail is disconnected, here and at Google. What was found is still stored; `accountsweep purge` deletes it.".to_string(),
        },
        &Revoked {
            connected: false,
            warning,
        },
    )
}

/// `scan gmail`: read the inbox's headers with the tool's own connection.
fn scan_gmail(
    store: &Store,
    secrets: &Keychain,
    since: Option<&str>,
    max: Option<u32>,
    mode: Mode,
) -> Result<Output, Error> {
    let since = since
        .map(|d| {
            time::Date::parse(d, time::macros::format_description!("[year]-[month]-[day]"))
                .map_err(|_| Error::coded(ErrorCode::Usage, "--since takes a day as YYYY-MM-DD"))
        })
        .transpose()?;
    let sweep = Extent::sweep();
    let extent = Extent {
        since,
        newest: max.or(sweep.newest.filter(|_| mode == Mode::Agent)),
        time_limit: sweep.time_limit.filter(|_| mode == Mode::Agent),
    };
    let r = gmail_scan::scan(
        store,
        secrets,
        &Https::new()?,
        &news::SystemClock,
        extent,
        &mut |r| {
            if mode == Mode::Human {
                eprint!(
                    "\rRead {} of about {} emails; {} items found.  ",
                    r.read_total, r.mailbox_total, r.items_total
                );
            }
            true
        },
    )?;
    if mode == Mode::Human && r.read >= 50 {
        eprintln!();
    }
    let mut human = format!(
        "Read {} emails ({} about an account, {} ignored). {} items in total.",
        r.read, r.stored, r.ignored, r.items_total
    );
    for w in &r.warnings {
        human.push_str(&format!("\nNote: {w}"));
    }
    human.push_str(if r.done {
        "\nRun `accountsweep breaches` to check them for known breaches, and `accountsweep list` to see them."
    } else {
        "\nNot finished: run it again to go on."
    });
    #[derive(Serialize)]
    struct Scanned<'a> {
        #[serde(flatten)]
        report: &'a gmail_scan::ScanReport,
        next: &'a str,
    }
    Output::same(
        human,
        &Scanned {
            report: &r,
            next: "accountsweep next --agent",
        },
    )
}

/// A recipe in a few fields.
#[derive(Serialize)]
struct RecipeSummary<'a> {
    id: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    site: Option<&'a str>,
    status: recipes::Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_verified: Option<&'a str>,
    actions: Vec<&'a str>,
}

impl<'a> RecipeSummary<'a> {
    fn of(r: &'a recipes::Recipe) -> Self {
        RecipeSummary {
            id: &r.id,
            name: &r.name,
            site: r.site.as_deref(),
            status: r.status,
            last_verified: r.last_verified.as_deref(),
            actions: r.actions.keys().map(String::as_str).collect(),
        }
    }
}

fn status_label(status: recipes::Status) -> &'static str {
    match status {
        recipes::Status::Draft => "draft",
        recipes::Status::Verified => "verified",
    }
}

fn human_recipe(r: &recipes::Recipe) -> String {
    let mut s = format!("{} ({})\n", r.name, r.id);
    s.push_str(&match (&r.status, &r.last_verified) {
        (recipes::Status::Verified, Some(d)) => format!("  verified on a real account on {d}\n"),
        _ => "  draft: not yet followed on a real account\n".to_string(),
    });
    if let Some(site) = &r.site {
        s.push_str(&format!("  site        {site}\n"));
    }
    if !r.also_on.is_empty() {
        s.push_str(&format!("  also on     {}\n", r.also_on.join(", ")));
    }
    let serves: Vec<&str> = r
        .serves
        .iter()
        .map(|v| match v {
            recipes::Serves::Site => "the site's own account",
            recipes::Serves::ConnectedApps => "connected apps",
            recipes::Serves::Devices => "signed-in devices",
        })
        .collect();
    s.push_str(&format!("  for         {}\n", serves.join(", ")));
    s.push_str(&format!(
        "  clicks      {}\n",
        if r.agent_clicks {
            "the agent (never the final delete)"
        } else {
            "you, guided by the agent"
        }
    ));
    for (name, a) in &r.actions {
        s.push_str(&format!(
            "\n{name}: {}\n",
            a.url.as_deref().unwrap_or("(the item's site)")
        ));
        if !a.expect.is_empty() {
            let shown: Vec<String> = a.expect.iter().map(|e| format!("\"{e}\"")).collect();
            s.push_str(&format!("  page shows  {}\n", shown.join(" or ")));
        }
        for (i, step) in a.steps.iter().enumerate() {
            s.push_str(&format!("  {}. {step}\n", i + 1));
        }
        if !a.steps_any.is_empty() {
            s.push_str("  when the alert named no app or device:\n");
            for (i, step) in a.steps_any.iter().enumerate() {
                s.push_str(&format!("  {}. {step}\n", i + 1));
            }
        }
        s.push_str(&format!("  success: {}\n", a.success));
        if let Some(f) = &a.fallback {
            s.push_str(&format!("  otherwise: {f}\n"));
        }
    }
    s
}

/// All items, each with its recommendation.
fn recommended_accounts(store: &Store) -> Result<Vec<Account>, Error> {
    let mut accounts = store.accounts()?;
    recommend::annotate(&mut accounts, recommend::today());
    Ok(accounts)
}

/// One item with its recommendation (computed with all items: a connected
/// app's use is also read from the site it signs in to).
fn recommended_account(store: &Store, id: &str) -> Result<Account, Error> {
    recommended_accounts(store)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| Error::coded(ErrorCode::NotFound, format!("no item with id '{id}'")))
}

/// "log out", "revoke access", ... for people.
fn action_label(action: Action) -> &'static str {
    match action {
        Action::Keep => "keep",
        Action::Logout => "log out",
        Action::Revoke => "revoke access",
        Action::Review => "review",
    }
}

fn read_stdin_limited() -> Result<String, Error> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take(u64::try_from(ingest::MAX_INPUT_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)?;
    if buf.len() > ingest::MAX_INPUT_BYTES {
        return Err(Error::coded(
            ErrorCode::InputTooLarge,
            format!("input is larger than {} bytes", ingest::MAX_INPUT_BYTES),
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| Error::coded(ErrorCode::InvalidJson, "input is not valid UTF-8"))
}

fn list_output(
    accounts: &[Account],
    limit: Option<usize>,
    offset: usize,
    mode: Mode,
) -> Result<Output, Error> {
    let total = accounts.len();
    let offset = offset.min(total);
    let rest = &accounts[offset..];
    let mut shown = limit
        .unwrap_or(if mode == Mode::Agent { 20 } else { rest.len() })
        .min(rest.len());
    // Agent output must stay under the size cap: shrink until it fits, but
    // always show at least one item so following `next_page` makes progress.
    let agent = loop {
        let items = rest[..shown]
            .iter()
            .map(|a| CompactItem {
                id: &a.id,
                site: &a.site,
                kind: a.kind.as_str(),
                conf: a.confidence,
                last_seen: a.last_seen.as_deref(),
                breaches: a.breaches.len(),
                rec: a.recommendation.as_ref().map(|r| r.action.as_str()),
            })
            .collect();
        let more = rest.len() - shown;
        let next_page = (more > 0).then(|| {
            ["accountsweep", "list", "--agent", "--offset"]
                .into_iter()
                .map(String::from)
                .chain(std::iter::once((offset + shown).to_string()))
                .collect()
        });
        let value = to_value(&CompactList {
            total,
            offset,
            shown,
            more,
            items,
            next_page,
        })?;
        let size = serde_json::to_string(&value).map(|s| s.len()).unwrap_or(0);
        if mode != Mode::Agent || size + 200 <= AGENT_OUTPUT_LIMIT || shown <= 1 {
            break value;
        }
        shown -= 1;
    };

    let full: Vec<&Account> = rest.iter().take(limit.unwrap_or(rest.len())).collect();
    let mut human = String::new();
    if total == 0 {
        human.push_str("Nothing found yet. Run `accountsweep next` to start.");
    } else if full.is_empty() {
        human.push_str(&format!(
            "No items after the first {offset} ({total} in total)."
        ));
    } else {
        human.push_str(&format!(
            "{:<17} {:<32} {:<16} {:>4}  {:<10}  {:<10}  {:<8}  {}\n",
            "ID", "SITE", "TYPE", "CONF", "FIRST", "LAST", "BREACHES", "SUGGESTED"
        ));
        for a in &full {
            let site: String = a.site.chars().take(32).collect();
            human.push_str(&format!(
                "{:<17} {:<32} {:<16} {:>4}  {:<10}  {:<10}  {:<8}  {}\n",
                a.id,
                site,
                a.kind.as_str(),
                a.confidence,
                a.first_seen.as_deref().unwrap_or("-"),
                a.last_seen.as_deref().unwrap_or("-"),
                match a.breaches.len() {
                    0 => "-".to_string(),
                    n => n.to_string(),
                },
                a.recommendation
                    .as_ref()
                    .map_or("-", |r| action_label(r.action)),
            ));
        }
        human.push_str("Run `accountsweep explain <id>` to see why an item has its suggestion.\n");
        let after = rest.len() - full.len();
        if after > 0 {
            human.push_str(&format!(
                "… {after} more (use --offset {})\n",
                offset + full.len()
            ));
        }
    }
    Ok(Output {
        human,
        json: to_value(&full)?,
        agent,
    })
}

/// The newest `limit` audit-log entries, oldest of them first. Agent output
/// shrinks to fit the size cap.
fn log_output(store: &Store, limit: usize, mode: Mode) -> Result<Output, Error> {
    let all = store.audit_entries()?;
    let total = all.len();
    let newest = &all[total - limit.min(total)..];

    #[derive(Serialize)]
    struct LogPage<'a> {
        entries: usize,
        shown: usize,
        items: &'a [accountsweep_core::audit::Entry],
    }
    let mut start = 0;
    let agent = loop {
        let page = &newest[start..];
        let value = to_value(&LogPage {
            entries: total,
            shown: page.len(),
            items: page,
        })?;
        let size = serde_json::to_string(&value).map(|s| s.len()).unwrap_or(0);
        if mode != Mode::Agent || size + 200 <= AGENT_OUTPUT_LIMIT || page.len() <= 1 {
            break value;
        }
        start += 1;
    };

    let mut human = String::new();
    if total == 0 {
        human.push_str("The audit log is empty: nothing has been decided or done yet.");
    } else {
        if newest.len() < total {
            human.push_str(&format!(
                "The newest {} of {total} entries (use --limit for more):\n",
                newest.len()
            ));
        }
        for e in newest {
            let mut line = format!("#{:<4} {}  {:<18}", e.seq, e.at, e.event);
            if let Some(item) = &e.item {
                match store.account(item)? {
                    Some(a) => line.push_str(&format!("  {} ({item})", a.site)),
                    None => line.push_str(&format!("  {item}")),
                }
            }
            for extra in [&e.action, &e.detail].into_iter().flatten() {
                line.push_str(&format!("  {extra}"));
            }
            human.push_str(line.trim_end());
            human.push('\n');
        }
        human.push_str("Run `accountsweep log --verify` to check that nothing was altered.");
    }
    Ok(Output {
        human,
        json: to_value(&LogPage {
            entries: total,
            shown: newest.len(),
            items: newest,
        })?,
        agent,
    })
}

/// "with Google (see the connected app of the same name)".
fn sign_in_note(provider: &str) -> &'static str {
    match provider {
        "microsoft" => "with Microsoft (see the connected app of the same name)",
        _ => "with Google (see the connected app of the same name)",
    }
}

fn human_account(a: &Account) -> String {
    let mut s = format!("{}  ({})\n", a.site, a.id);
    let mut line = |k: &str, v: Option<&str>| {
        if let Some(v) = v {
            s.push_str(&format!("  {k:<11} {v}\n"));
        }
    };
    line("type", Some(a.kind.as_str()));
    line("domain", a.domain.as_deref());
    line("label", a.label.as_deref());
    line("provider", a.provider.as_deref());
    line("signed in", a.signed_in_with.as_deref().map(sign_in_note));
    line("confidence", Some(&a.confidence.to_string()));
    line("first seen", a.first_seen.as_deref());
    line("last seen", a.last_seen.as_deref());
    line("status", Some(&a.status));
    let evidence = a
        .evidence
        .iter()
        .map(|(k, v)| format!("{k} ×{v}"))
        .collect::<Vec<_>>()
        .join(", ");
    line("evidence", Some(&evidence));
    for b in &a.breaches {
        s.push_str(&format!("  {:<11} {}\n", "breach", breach_line(b)));
    }
    if !a.breaches.is_empty() {
        s.push_str(&format!("  {}\n", hibp::ATTRIBUTION));
    }
    for n in &a.news {
        s.push_str(&format!(
            "  {:<11} {} ({}, {}) [{}]\n  {:<11} {}\n",
            "news",
            n.title,
            n.outlet,
            n.seen_on,
            news::LABEL,
            "",
            n.url
        ));
    }
    if !a.news.is_empty() {
        s.push_str(&format!("  {}\n", news::ATTRIBUTION));
    }
    if let Some(r) = &a.recommendation {
        s.push_str(&format!(
            "  {:<11} {} ({})\n  {:<11} {}\n",
            "suggested",
            action_label(r.action),
            r.code,
            "why",
            r.say
        ));
    }
    s
}

/// "Example (2024-03-01, 1200 accounts): Email addresses, Passwords".
fn breach_line(b: &Breach) -> String {
    let verified = if b.verified { "" } else { ", unverified" };
    format!(
        "{} ({}, {} accounts{verified}): {}",
        b.title,
        b.breach_date,
        b.pwn_count,
        b.data_classes.join(", ")
    )
}

fn human_instruction(i: &Instruction) -> String {
    match &i.step {
        Step::AskUser {
            input: flow::InputKind::Text,
            say,
            answer_with,
            ..
        } => format!(
            "{say}\n\nAnswer with: {} \"<your reply>\"",
            answer_with.join(" ")
        ),
        Step::AskUser {
            input,
            options,
            say,
            answer_with,
            ..
        } => {
            let hint = match input {
                flow::InputKind::YesNo => "yes|no".to_string(),
                flow::InputKind::Choice => options
                    .iter()
                    .map(|o| o.value)
                    .collect::<Vec<_>>()
                    .join("|"),
                _ => options
                    .iter()
                    .map(|o| o.value)
                    .collect::<Vec<_>>()
                    .join(","),
            };
            format!("{say}\n\nAnswer with: {} <{hint}>", answer_with.join(" "))
        }
        Step::BrowserAct { card, say } => {
            let steps: Vec<String> = card
                .steps
                .iter()
                .enumerate()
                .map(|(i, s)| format!("  {}. {s}", i + 1))
                .collect();
            format!(
                "{say}\n\nYour AI agent opens {} in your browser{}:\n{}\nIt worked if: {}\nThen: {} {}<{}>",
                card.url,
                if card.agent_clicks {
                    " and does this"
                } else {
                    ", and you do this"
                },
                steps.join("\n"),
                card.success,
                card.report_with.join(" "),
                if card.items.is_empty() { "" } else { "<item> " },
                card.results.join("|")
            )
        }
        Step::BrowserRead { url, .. } => format!(
            "Next step: your AI agent reads the names listed on {url} in your browser and passes them to `accountsweep ingest`.
Ask your agent to continue the sweep, or run `accountsweep skip browser` to go on without your browser."
        ),
        Step::ConnectorRead { queries, .. } => format!(
            "Next step: your AI agent searches your Gmail with its connector ({} searches) and passes the results to `accountsweep ingest`.\nAsk your agent to continue the sweep, or run `accountsweep skip gmail` to skip Gmail.",
            queries.len()
        ),
        Step::Run { command, say } => {
            format!("{say}\n\nNext step: run `{}`.", command.join(" "))
        }
        Step::HumanStep { say } | Step::Done { say } => say.clone(),
    }
}

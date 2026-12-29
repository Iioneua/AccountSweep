//! End-to-end tests of the `accountsweep` binary.
//!
//! - every `--json` / `--agent` output is one line that validates against its schema,
//! - a full Basic sweep runs in `--agent` mode within the token budget,
//! - exit codes reflect success or failure.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use accountsweep_core::hibp;
use accountsweep_core::model::NewsMention;
use accountsweep_core::news;
use accountsweep_core::output::AGENT_OUTPUT_LIMIT;
use accountsweep_core::rules::rules;
use accountsweep_core::schemas;
use accountsweep_core::store::Store;
use serde_json::Value;

/// Agent-facing output allowed for discovery on the fixture inbox: consent,
/// sources, every search and ingest, and the breach check (SPEC §5, D99).
/// Kept apart so a query-pack change can't hide inside the whole-flow total.
const DISCOVERY_BUDGET_BYTES: usize = 10 * 1024;

/// Agent-facing output allowed for the whole fixture sweep, from consent to
/// its last step (SPEC §5, D99), excluding what the agent reads through its
/// own connectors and anything the user asks for on the side, such as `list`.
const SWEEP_BUDGET_BYTES: usize = 16 * 1024;

/// One approved step's instruction (a card, or its guided step), D129.
const CARD_BUDGET_BYTES: usize = 1200;

/// One approved step's instruction plus its `mark` reply, D129.
const ITEM_BUDGET_BYTES: usize = 1400;

/// A card for two steps on one page: a card's budget plus 300 bytes per
/// extra item (D133). With its marks it stays within two items' budget.
const GROUP_CARD_BUDGET_BYTES: usize = CARD_BUDGET_BYTES + 300;

/// The four account-page reads and their replies, together (D129).
const PAGES_BUDGET_BYTES: usize = 2560;

/// A page read that checks a revoke, and its reply (D129).
const VERIFY_BUDGET_BYTES: usize = 600;

struct TempHome(PathBuf);

impl TempHome {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "accountsweep-cli-{}-{}-{}",
            std::process::id(),
            name,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        TempHome(dir)
    }
    fn arg(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    run_with_stdin(args, None)
}

fn run_with_stdin(args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_accountsweep"))
        .args(args)
        .env_remove("ACCOUNTSWEEP_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("binary runs");
    {
        let mut pipe = child.stdin.take().expect("stdin");
        if let Some(input) = stdin {
            pipe.write_all(input.as_bytes()).expect("write stdin");
        }
    }
    child.wait_with_output().expect("binary finishes")
}

fn validate(schema: &str, value: &Value) {
    let doc: Value =
        serde_json::from_str(schemas::get(schema).expect("schema exists").json).expect("JSON");
    let validator = jsonschema::draft202012::new(&doc).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|e| e.to_string())
        .collect();
    assert!(errors.is_empty(), "{schema} invalid: {errors:?}\n{value}");
}

/// Parse the single stdout line and validate it against `schema`.
fn single_line(out: &Output, schema: &str) -> Value {
    let stdout = String::from_utf8(out.stdout.clone()).expect("stdout is UTF-8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "must print exactly one line, got: {stdout}");
    let value: Value = serde_json::from_str(lines[0]).expect("stdout is JSON");
    validate(schema, &value);
    value
}

/// Store the recorded HIBP catalog in `home`'s database, dated now.
fn seed_catalog(home: &TempHome) {
    let bytes = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures/hibp/breaches.json"),
    )
    .expect("catalog fixture exists");
    let catalog = hibp::parse_catalog(&bytes).expect("parses");
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("formats");
    Store::open(&home.0)
        .expect("opens")
        .replace_catalog(&catalog, &now)
        .expect("stores");
}

/// Record a news search for every site, as if `accountsweep news` had just
/// run: one recent mention for Example Bank, none for the rest.
fn seed_news(home: &TempHome) {
    let store = Store::open(&home.0).expect("opens");
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("formats");
    for site in news::sites(&store).expect("sites") {
        let mentions = if site.name == "Example Bank" {
            vec![NewsMention {
                about: site.name.clone(),
                title: "Example Bank customers report login problems after cyberattack".into(),
                url: "https://smallnews.example/2026/11/bank-outage".into(),
                outlet: "smallnews.example".into(),
                seen_on: "2026-11-20".into(),
                tier: 2,
            }]
        } else {
            Vec::new()
        };
        store
            .record_news(&site.domain, "ok", &mentions, &now)
            .expect("records");
    }
}

fn sweep_file(query_id: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../core/tests/fixtures/sweep/gmail")
        .join(format!("{query_id}.json"));
    fs::read_to_string(path).expect("sweep fixture exists")
}

/// Runs an agent-mode command, checks schema + size, and adds to the budget.
struct AgentSession {
    home: TempHome,
    bytes: usize,
}

impl AgentSession {
    fn new(name: &str) -> Self {
        AgentSession {
            home: TempHome::new(name),
            bytes: 0,
        }
    }

    fn call(&mut self, args: &[&str], stdin: Option<&str>) -> Value {
        let (value, size) = self.call_aside(args, stdin);
        self.bytes += size;
        value
    }

    /// Like `call`, but for something the user asks for on the side (such
    /// as `list`): checked the same way, not counted in the sweep's budget.
    fn call_aside(&self, args: &[&str], stdin: Option<&str>) -> (Value, usize) {
        let home = self.home.arg();
        let mut full = vec!["--agent", "--home", &home];
        full.extend_from_slice(args);
        let out = run_with_stdin(&full, stdin);
        let schema = if args.first() == Some(&"next") {
            "next.v1"
        } else {
            "envelope.v1"
        };
        let value = single_line(&out, schema);
        let size = out.stdout.len();
        assert!(
            size <= AGENT_OUTPUT_LIMIT,
            "`{}` printed {size} bytes; agent outputs must stay under {AGENT_OUTPUT_LIMIT}",
            args.join(" ")
        );
        (value, size)
    }

    /// Run an agent-mode command that must fail; returns its envelope.
    fn refused(&self, args: &[&str]) -> Value {
        let home = self.home.arg();
        let mut full = vec!["--agent", "--home", &home];
        full.extend_from_slice(args);
        let out = run(&full);
        assert!(!out.status.success(), "`{}` succeeded", args.join(" "));
        single_line(&out, "envelope.v1")
    }

    fn assert_within(&self, budget: usize, what: &str) {
        assert!(
            self.bytes <= budget,
            "agent-facing output for {what} was {} bytes; budget is {budget}",
            self.bytes
        );
    }

    /// Follow `next` through every `connector_read`, piping `results(id)`
    /// to `ingest_with` for each search. Returns the ids in hand-out order.
    fn run_searches(&mut self, results: impl Fn(&str) -> String) -> Vec<String> {
        let mut ids = Vec::new();
        for _ in 0..30 {
            let i = self.call(&["next"], None);
            if i["do"] != "connector_read" {
                return ids;
            }
            let ingest_with: Vec<String> =
                serde_json::from_value(i["ingest_with"].clone()).expect("argv");
            let ingest_args: Vec<&str> = ingest_with[1..].iter().map(String::as_str).collect();
            for q in i["queries"].as_array().expect("queries") {
                let id = q["id"].as_str().expect("id");
                let env = self.call(&ingest_args, Some(&results(id)));
                assert_eq!(env["ok"], true, "{env}");
                ids.push(id.to_string());
            }
        }
        panic!("the sweep never finished: {ids:?}");
    }
}

#[test]
fn full_basic_sweep_in_agent_mode_stays_within_token_budget() {
    let mut s = AgentSession::new("sweep");

    let i = s.call(&["next"], None);
    assert_eq!(i["do"], "ask_user");
    assert_eq!(i["key"], "consent");

    let mut answer: Vec<String> = serde_json::from_value(i["answer_with"].clone()).expect("argv");
    answer.push("yes".into());
    let args: Vec<&str> = answer[1..].iter().map(String::as_str).collect();
    assert_eq!(s.call(&args, None)["ok"], true);

    let i = s.call(&["next"], None);
    assert_eq!(i["key"], "sources");
    assert_eq!(s.call(&["answer", "sources", "gmail"], None)["ok"], true);

    // Searches come in several instructions; follow `next` until done.
    let ids = s.run_searches(sweep_file);
    assert_eq!(ids.len(), rules().queries.len());

    // The breach check: a recorded catalog, cached as if downloaded just
    // now, so the command uses it and never touches the network.
    seed_catalog(&s.home);
    let i = s.call(&["next"], None);
    assert_eq!(i["do"], "run");
    assert_eq!(i["phase"], "enrich");
    let command: Vec<String> = serde_json::from_value(i["command"].clone()).expect("argv");
    assert_eq!(command, ["accountsweep", "breaches", "--agent"]);
    let report = s.call(&["breaches"], None);
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["data"]["downloaded"], false);
    assert_eq!(report["data"]["breached"], 2);
    s.assert_within(DISCOVERY_BUDGET_BYTES, "discovery");

    // The review, straight after the breach check (no news step, D119): a
    // numbered list; the user's reply goes to `answer_with` word for word.
    let i = s.call(&["next"], None);
    assert_eq!(i["do"], "ask_user");
    assert_eq!(i["phase"], "review");
    assert_eq!(i["input"], "text");
    let say = i["say"].as_str().expect("say");
    assert!(say.contains("Found 18 items"), "{say}");
    assert!(say.contains("2 of the 9 sites checked"), "{say}");
    assert!(!say.contains("security news"), "{say}");
    assert!(say.contains("\n1. Example Shop — log out"), "{say}");
    let mut reply: Vec<String> = serde_json::from_value(i["answer_with"].clone()).expect("argv");
    reply.push("1 logout, 4 delete".into());
    let args: Vec<&str> = reply[1..].iter().map(String::as_str).collect();
    let chosen = s.call(&args, None);
    assert_eq!(chosen["data"]["result"], "selected", "{chosen}");
    assert_eq!(chosen["data"]["items"], 2, "{chosen}");

    // The read-back, and the user's explicit yes.
    let i = s.call(&["next"], None);
    assert_eq!(i["phase"], "approve");
    assert_eq!(i["key"], "approve_confirm");
    let say = i["say"].as_str().expect("say");
    assert!(
        say.starts_with("Your plan: 1) log out of Example Shop everywhere and change its password; 2) delete your "),
        "{say}"
    );
    assert!(say.contains("(you finish this step yourself)"), "{say}");
    let mut confirm: Vec<String> = serde_json::from_value(i["answer_with"].clone()).expect("argv");
    confirm.push("yes".into());
    let args: Vec<&str> = confirm[1..].iter().map(String::as_str).collect();
    assert_eq!(s.call(&args, None)["ok"], true);
    let before_acting = s.bytes;

    // Acting, one approved step at a time, each answered with `mark`. Its
    // cost is budgeted per item (D129), not in the sweep's budget.
    // 1) Example Shop has no recipe: the generic card; the agent opens the
    //    page and the user clicks.
    let (card, card_bytes) = s.call_aside(&["next"], None);
    assert_eq!(card["phase"], "act");
    assert_eq!(card["do"], "browser_act", "{card}");
    assert_eq!(card["url"], "https://shop.example/");
    assert_eq!(card["agent_clicks"], false);
    assert!(
        card["say"]
            .as_str()
            .expect("say")
            .starts_with("Step 1 of 2: log out of Example Shop everywhere"),
        "{card}"
    );
    let mut report_with: Vec<String> =
        serde_json::from_value(card["report_with"].clone()).expect("argv");
    report_with.push("done_user_confirmed".into());
    let args: Vec<&str> = report_with[1..].iter().map(String::as_str).collect();
    let (marked, mark_bytes) = s.call_aside(&args, None);
    assert_eq!(marked["data"]["result"], "done_user_confirmed", "{marked}");
    assert!(card_bytes <= CARD_BUDGET_BYTES, "card: {card_bytes} bytes");
    assert!(
        card_bytes + mark_bytes <= ITEM_BUDGET_BYTES,
        "card + mark: {} bytes",
        card_bytes + mark_bytes
    );
    // 2) The game is known only by name: no page to open, so the user does
    //    it, guided, and their answer goes to `mark`.
    let (step, step_bytes) = s.call_aside(&["next"], None);
    assert_eq!(step["do"], "ask_user", "{step}");
    assert_eq!(
        (step["phase"].as_str(), step["key"].as_str()),
        (Some("act"), Some("act"))
    );
    assert!(
        step["say"]
            .as_str()
            .expect("say")
            .contains("I don't know this site's address"),
        "{step}"
    );
    let mut answer: Vec<String> =
        serde_json::from_value(step["answer_with"].clone()).expect("argv");
    assert_eq!(answer[1], "mark");
    answer.push("skipped".into());
    let args: Vec<&str> = answer[1..].iter().map(String::as_str).collect();
    let (marked, mark_bytes) = s.call_aside(&args, None);
    assert_eq!(marked["data"]["result"], "skipped", "{marked}");
    assert!(step_bytes + mark_bytes <= ITEM_BUDGET_BYTES);
    assert_eq!(s.bytes, before_acting);

    // The report: saved as a web page in the data folder. The agent gets
    // its path and counts, never the account list.
    let i = s.call(&["next"], None);
    assert_eq!(i["do"], "run");
    assert_eq!(i["phase"], "report");
    let command: Vec<String> = serde_json::from_value(i["command"].clone()).expect("argv");
    assert_eq!(command, ["accountsweep", "report", "--agent"]);
    let saved = s.call(&["report"], None);
    assert_eq!(saved["ok"], true, "{saved}");
    assert_eq!(saved["data"]["plan"], "approved", "{saved}");
    assert_eq!(saved["data"]["items"], 18, "{saved}");
    assert!(!saved.to_string().contains("Example Shop"), "{saved}");
    let path = PathBuf::from(saved["data"]["path"].as_str().expect("path"));
    assert_eq!(path, s.home.0.join("report.html"));
    let page = fs::read_to_string(&path).expect("report saved");
    assert!(page.contains("Example Shop") && !page.contains("<script"));

    let i = s.call(&["next"], None);
    assert_eq!(i["do"], "done");
    let say = i["say"].as_str().expect("say");
    assert!(
        say.contains("Of the 2 steps you approved: 1 done, 1 skipped."),
        "{say}"
    );
    assert!(
        say.contains("Your report is saved on this computer: "),
        "{say}"
    );
    s.assert_within(SWEEP_BUDGET_BYTES, "the whole sweep");

    // The user asking for the list afterwards isn't part of the sweep.
    let (list, _) = s.call_aside(&["list"], None);
    assert_eq!(list["data"]["total"], 18);
    let breached = list["data"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|item| item["breaches"].as_u64().unwrap_or(0) > 0)
        .count();
    assert_eq!(breached, 2, "{list}");
    let items = list["data"]["items"].as_array().expect("items");
    assert!(items.iter().all(|item| item["rec"].is_string()), "{list}");

    // "Why?" for the breached shop: a short prepared reason.
    let shop = items
        .iter()
        .find(|item| item["site"] == "Example Shop")
        .expect("shop");
    let id = shop["id"].as_str().expect("id");
    assert_eq!(shop["rec"], "logout");
    let (why, _) = s.call_aside(&["explain", id], None);
    assert_eq!(why["data"]["rec"], "logout", "{why}");
    assert_eq!(why["data"]["code"], "BREACH_DOMAIN_PW", "{why}");
    assert_eq!(why["data"]["advice"][0], "change_password", "{why}");
    let reason = why["data"]["say"].as_str().expect("say");
    assert!(reason.contains("2025-01-15"), "{reason}");

    let home = s.home.arg();
    let out = run(&["--agent", "--home", &home, "explain", "acc_000000000000"]);
    assert!(!out.status.success());
    assert_eq!(
        single_line(&out, "envelope.v1")["error"]["code"],
        "NOT_FOUND"
    );
}

#[test]
fn news_runs_only_when_the_user_asks_for_it() {
    let mut s = AgentSession::new("news-on-request");
    s.call(&["answer", "consent", "yes"], None);
    s.call(&["answer", "sources", "gmail"], None);
    s.run_searches(sweep_file);
    seed_catalog(&s.home);
    assert_eq!(s.call(&["breaches"], None)["ok"], true);

    // The sweep never asks about news, and `news` refuses until the user
    // agreed, saying how to agree.
    assert_eq!(s.call(&["next"], None)["key"], "review");
    let refused = s.refused(&["news"]);
    assert_eq!(refused["error"]["code"], "CONSENT_REQUIRED", "{refused}");
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("GDELT") && message.contains("accountsweep answer news yes"),
        "{message}"
    );

    // After the user's yes, a run with every site already searched (seeded
    // here, so no network) finds nothing left, and the review says what
    // the search found.
    assert_eq!(s.call(&["answer", "news", "yes"], None)["ok"], true);
    seed_news(&s.home);
    let report = s.call(&["news"], None);
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["data"]["left"], 0, "{report}");
    let i = s.call(&["next"], None);
    assert_eq!(i["key"], "review");
    let say = i["say"].as_str().expect("say");
    assert!(
        say.contains("Recent security news names 1 of the 9 sites searched"),
        "{say}"
    );

    // The bank is in the news: a review, with the headline as the reason,
    // and `show` lists the mention with GDELT's attribution.
    let (list, _) = s.call_aside(&["list"], None);
    let bank = list["data"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["site"] == "Example Bank")
        .expect("bank")
        .clone();
    let bank_id = bank["id"].as_str().expect("id");
    let (why, _) = s.call_aside(&["explain", bank_id], None);
    assert_eq!(why["data"]["code"], "NEWS_RECENT", "{why}");
    assert_eq!(why["data"]["rec"], "review", "{why}");
    let home = s.home.arg();
    let out = run(&["--home", &home, "show", bank_id]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Example Bank customers report login problems after cyberattack (smallnews.example, 2026-11-20) [news mention]"),
        "{text}"
    );
    assert!(text.contains(news::ATTRIBUTION), "{text}");
}

#[test]
fn list_pages_through_every_item_in_agent_mode() {
    let mut s = AgentSession::new("paging");
    s.call(&["answer", "consent", "yes"], None);
    let items: Vec<String> = (1..=30)
        .map(|n| {
            format!(
                r#"{{"message_id":"<n{n}@site{n:02}.example>","from":"Example Site {n:02} <hi@site{n:02}.example>"}}"#
            )
        })
        .collect();
    let batch = format!(
        r#"{{"schema":"accountsweep.ingest.gmail_headers.v1","query_id":"signups","items":[{}]}}"#,
        items.join(",")
    );
    assert_eq!(
        s.call(&["ingest", "--kind", "gmail_headers"], Some(&batch))["data"]["stored"],
        30
    );

    // Even a large --limit is cut to fit the agent output cap...
    let page = s.call(&["list", "--limit", "50"], None);
    let shown = page["data"]["shown"].as_u64().expect("shown");
    assert!(shown < 30, "{page}");
    assert_eq!(page["data"]["more"].as_u64(), Some(30 - shown));

    // ...and next_page leads through every item exactly once.
    let mut seen = std::collections::BTreeSet::new();
    let mut args: Vec<String> = vec!["list".into()];
    for _ in 0..10 {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let page = s.call(&argv, None);
        for item in page["data"]["items"].as_array().expect("items") {
            assert!(seen.insert(item["id"].as_str().expect("id").to_string()));
        }
        let Some(next) = page["data"]["next_page"].as_array() else {
            assert_eq!(page["data"]["more"], 0);
            break;
        };
        let next: Vec<String> = next
            .iter()
            .map(|a| a.as_str().expect("arg").to_string())
            .collect();
        assert_eq!(next[0], "accountsweep");
        args = next[1..]
            .iter()
            .filter(|a| *a != "--agent")
            .cloned()
            .collect();
    }
    assert_eq!(seen.len(), 30);
}

#[test]
fn connector_read_hands_out_every_query_in_the_pack() {
    let mut s = AgentSession::new("pack");
    s.call(&["answer", "consent", "yes"], None);
    s.call(&["answer", "sources", "gmail"], None);
    let ids = s.run_searches(|id| {
        format!(
            r#"{{"schema":"accountsweep.ingest.gmail_headers.v1","query_id":"{id}","items":[]}}"#
        )
    });
    let expected: Vec<String> = rules().queries.iter().map(|q| q.id.clone()).collect();
    assert_eq!(ids, expected);
}

#[test]
fn ingest_errors_are_enveloped_and_do_not_echo_content() {
    let mut s = AgentSession::new("ingest-err");
    let env = s.call(
        &["ingest", "--kind", "gmail_headers"],
        Some(&sweep_file("signups")),
    );
    assert_eq!(env["error"]["code"], "CONSENT_REQUIRED");

    s.call(&["answer", "consent", "yes"], None);
    let bad = r#"{"schema":"accountsweep.ingest.gmail_headers.v1","query_id":"signups","items":[
        {"message_id":"<x@shop.example>","from":"a@shop.example","subject":"Hi","date":"2024-01-01","body":"PRIVATE-TEXT"}]}"#;
    let env = s.call(&["ingest", "--kind", "gmail_headers"], Some(bad));
    assert_eq!(env["error"]["code"], "SCHEMA_VIOLATION");
    assert!(!env.to_string().contains("PRIVATE-TEXT"));

    let env = s.call(&["ingest", "--kind", "passwords"], Some("{}"));
    assert_eq!(env["error"]["code"], "UNKNOWN_KIND");
}

/// Windows PowerShell 5.1 puts a UTF-8 byte-order mark in front of text it
/// pipes to a program (`@'…'@ | accountsweep ingest …`), and CRLF line ends.
#[test]
fn ingest_accepts_what_windows_powershell_pipes() {
    let mut s = AgentSession::new("bom");
    s.call(&["answer", "consent", "yes"], None);
    let input = format!(
        "\u{feff}{}\r\n",
        sweep_file("signups").replace('\n', "\r\n")
    );
    let env = s.call(&["ingest", "--kind", "gmail_headers"], Some(&input));
    assert_eq!(env["ok"], true, "{env}");
    assert_eq!(env["data"]["stored"], 4, "{env}");
}

#[test]
fn purge_needs_confirmation_then_deletes() {
    let mut s = AgentSession::new("purge");
    s.call(&["answer", "consent", "yes"], None);
    assert_eq!(s.call(&["purge"], None)["error"]["code"], "USAGE");
    assert_eq!(s.call(&["purge", "--yes"], None)["data"]["deleted"], true);
    // After purge the tool starts over and asks for consent again.
    assert_eq!(s.call(&["next"], None)["key"], "consent");
}

#[test]
fn consent_reset_forgets_the_answer() {
    let mut s = AgentSession::new("consent");
    s.call(&["answer", "consent", "yes"], None);
    assert_eq!(s.call(&["consent"], None)["data"]["consent"], "yes");
    assert_eq!(
        s.call(&["consent", "--reset"], None)["data"]["consent"],
        Value::Null
    );
}

#[test]
fn the_audit_log_lists_decisions_and_verifies_its_chain() {
    let mut s = AgentSession::new("audit-log");
    assert_eq!(s.call(&["log"], None)["data"]["entries"], 0);
    s.call(&["answer", "consent", "yes"], None);
    s.call(&["answer", "sources", "gmail"], None);
    s.call(&["consent", "--reset"], None);

    let log = s.call(&["log"], None);
    assert_eq!(log["data"]["entries"], 3);
    let events: Vec<&str> = log["data"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|e| e["event"].as_str().expect("event"))
        .collect();
    assert_eq!(
        events,
        ["consent_given", "sources_chosen", "consent_withdrawn"]
    );
    assert_eq!(log["data"]["items"][1]["detail"], "gmail");
    // Hashes stay in the database; the output has no use for them.
    assert!(log["data"]["items"][0].get("hash").is_none());
    let newest = s.call(&["log", "--limit", "1"], None);
    assert_eq!(newest["data"]["shown"], 1);
    assert_eq!(newest["data"]["items"][0]["event"], "consent_withdrawn");

    let ok = s.call(&["log", "--verify"], None);
    assert_eq!(ok["data"]["intact"], true);
    assert_eq!(ok["data"]["entries"], 3);

    // Changed behind the tool's back: the check fails with its own code.
    let db = rusqlite::Connection::open(s.home.0.join("accountsweep.db")).expect("opens");
    db.execute_batch(
        "DROP TRIGGER audit_log_no_update;
         UPDATE audit_log SET event = 'consent_refused' WHERE seq = 1;",
    )
    .expect("tampers");
    let broken = s.refused(&["log", "--verify"]);
    assert_eq!(broken["error"]["code"], "AUDIT_LOG_BROKEN");
    assert!(
        broken["error"]["message"]
            .as_str()
            .expect("message")
            .contains("entry 1"),
        "{broken}"
    );
}

#[test]
fn recipes_are_listed_shown_and_checked() {
    let mut s = AgentSession::new("recipes");
    let list = s.call(&["recipes", "list"], None);
    let ids: Vec<&str> = list["data"]
        .as_array()
        .expect("list")
        .iter()
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids.len(), 9);
    assert!(
        ids.contains(&"dropbox") && ids.contains(&"generic"),
        "{ids:?}"
    );
    // Only these have been followed on a real account.
    let verified: Vec<&str> = list["data"]
        .as_array()
        .expect("list")
        .iter()
        .filter(|r| r["status"] == "verified")
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    assert_eq!(verified, ["google-connections"]);

    let dropbox = s.call(&["recipes", "show", "dropbox"], None);
    assert_eq!(dropbox["data"]["site"], "dropbox.com");
    assert_eq!(dropbox["data"]["actions"], serde_json::json!(["logout"]));
    assert_eq!(
        s.refused(&["recipes", "show", "nope"])["error"]["code"],
        "NOT_FOUND"
    );

    // A contributor's file: checked with the same rules.
    let good = s.home.0.join("example.toml");
    std::fs::create_dir_all(&s.home.0).expect("dir");
    std::fs::write(
        &good,
        "name = \"Example\"\nsite = \"example.com\"\nserves = [\"site\"]\nstatus = \"draft\"\nagent_clicks = true\n\n[actions.logout]\nurl = \"https://example.com/security\"\nsteps = [\"Sign out of every other session.\"]\nexpect = [\"Your sessions\"]\nsuccess = \"Only this browser is listed.\"\n",
    )
    .expect("writes");
    let ok = s.call(&["recipes", "validate", good.to_str().expect("path")], None);
    assert_eq!(ok["data"]["id"], "example");
    let bad = s.home.0.join("bad.toml");
    std::fs::write(
        &bad,
        std::fs::read_to_string(&good)
            .expect("reads")
            .replace("https://example.com/security", "https://evil.test/security"),
    )
    .expect("writes");
    let refused = s.refused(&["recipes", "validate", bad.to_str().expect("path")]);
    assert_eq!(refused["error"]["code"], "SCHEMA_VIOLATION");
    assert!(
        refused["error"]["message"]
            .as_str()
            .expect("message")
            .contains("stay on example.com"),
        "{refused}"
    );
}

#[test]
fn version_flag_prints_crate_version() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")), "got: {stdout}");
}

#[test]
fn schemas_list_json_is_a_valid_envelope_listing_every_schema() {
    let out = run(&["schemas", "list", "--json"]);
    assert!(out.status.success());
    let env = single_line(&out, "envelope.v1");
    let names: Vec<&str> = env["data"]
        .as_array()
        .expect("data is a list")
        .iter()
        .map(|s| s["name"].as_str().expect("name"))
        .collect();
    let expected: Vec<&str> = schemas::ALL.iter().map(|s| s.name).collect();
    assert_eq!(names, expected);
}

#[test]
fn schemas_show_prints_the_schema_document() {
    let out = run(&["schemas", "show", "next.v1"]);
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).expect("schema JSON");
    assert_eq!(doc["$id"], "urn:accountsweep:schema:next:v1");
}

#[test]
fn unknown_schema_fails_with_stable_error_code() {
    let out = run(&["schemas", "show", "nope.v9", "--json"]);
    assert!(!out.status.success());
    let env = single_line(&out, "envelope.v1");
    assert_eq!(env["error"]["code"], "UNKNOWN_SCHEMA");
}

#[test]
fn errors_in_human_mode_go_to_stderr_only() {
    let out = run(&["schemas", "show", "nope.v9"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown schema"));
}

#[test]
fn review_pages_refuses_stale_lists_and_resets() {
    let mut s = AgentSession::new("review");
    s.call(&["answer", "consent", "yes"], None);
    s.call(&["answer", "sources", "gmail"], None);
    let items: Vec<String> = (1..=30)
        .map(|n| {
            format!(
                r#"{{"message_id":"<r{n}@site{n:02}.example>","from":"Example Site {n:02} <hi@site{n:02}.example>"}}"#
            )
        })
        .collect();
    let batch = format!(
        r#"{{"schema":"accountsweep.ingest.gmail_headers.v1","query_id":"signups","items":[{}]}}"#,
        items.join(",")
    );
    s.call(&["ingest", "--kind", "gmail_headers"], Some(&batch));
    s.call(&["skip", "gmail"], None);
    s.call(&["skip", "breaches"], None);

    // 30 items don't fit on one page; "more" shows the rest.
    let i = s.call(&["next"], None);
    assert_eq!(i["key"], "review");
    let say = i["say"].as_str().expect("say");
    assert!(say.contains("\"more\""), "{say}");
    let shown = say.lines().filter(|l| l.contains(" — ")).count();
    assert!((1..30).contains(&shown), "{say}");
    let answer_with: Vec<String> = serde_json::from_value(i["answer_with"].clone()).expect("argv");
    let mut more: Vec<&str> = answer_with[1..].iter().map(String::as_str).collect();
    more.push("more");
    let page = s.call(&more, None);
    assert_eq!(page["data"]["result"], "page");
    assert_eq!(page["data"]["from"], shown + 1);
    let i = s.call(&["next"], None);
    let say = i["say"].as_str().expect("say");
    assert!(
        say.starts_with(&format!("More of my suggestions ({}-30 of 30):", shown + 1)),
        "{say}"
    );
    // The last page offers no "more": nothing is left.
    assert!(!say.contains("\"more\""), "{say}");

    // A reply to another list is refused.
    let stale = s.refused(&["approve", "--list", "000000000000", "--chat", "1 delete"]);
    assert_eq!(stale["error"]["code"], "LIST_CHANGED");

    // A reply starting with "-" reaches the parser (not the option parser),
    // which refuses it; then a reset: the review starts over from item 1.
    let mut pick: Vec<&str> = answer_with[1..].iter().map(String::as_str).collect();
    pick.push("-1 delete");
    assert_eq!(s.refused(&pick)["error"]["code"], "INVALID_ANSWER");
    assert_eq!(s.call(&["approve", "--reset"], None)["ok"], true);
    let i = s.call(&["next"], None);
    assert!(
        i["say"]
            .as_str()
            .expect("say")
            .contains("most urgent first (1-"),
        "{i}"
    );
}

#[test]
fn report_formats_go_to_files_or_the_terminal_never_to_the_agent() {
    let home = TempHome::new("report");
    let h = home.arg();
    run(&["--home", &h, "answer", "consent", "yes"]);
    run(&["--home", &h, "answer", "sources", "gmail"]);
    run_with_stdin(
        &["--home", &h, "ingest", "--kind", "gmail_headers"],
        Some(&sweep_file("signups")),
    );

    // People can read Markdown in the terminal; nothing is saved.
    let out = run(&["--home", &h, "report", "--format", "md"]);
    assert!(out.status.success());
    let md = String::from_utf8_lossy(&out.stdout);
    assert!(md.starts_with("# AccountSweep report"), "{md}");
    assert!(md.contains("You haven't chosen anything yet."), "{md}");
    assert!(!home.0.join("report.md").exists());

    // JSON to a chosen file follows report.v1.
    let file = home.0.join("mine.json");
    let file_arg = file.to_string_lossy().into_owned();
    let out = run(&[
        "--home", &h, "report", "--format", "json", "--out", &file_arg,
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("keep it private"));
    let doc: Value =
        serde_json::from_str(&fs::read_to_string(&file).expect("saved")).expect("JSON");
    assert_eq!(doc["schema"], "accountsweep.report.v1");
    assert_eq!(doc["plan"]["status"], "not_chosen");

    // An agent gets the path, never the content, whatever the format.
    let out = run(&["--agent", "--home", &h, "report", "--format", "md"]);
    let env = single_line(&out, "envelope.v1");
    assert_eq!(env["ok"], true, "{env}");
    assert!(home.0.join("report.md").exists());
    assert!(!env.to_string().contains("AccountSweep report"), "{env}");

    let out = run(&["--agent", "--home", &h, "report", "--format", "xml"]);
    assert!(!out.status.success());
    assert_eq!(single_line(&out, "envelope.v1")["error"]["code"], "USAGE");

    // `purge` deletes reports in the data folder (not files saved elsewhere).
    fs::remove_file(&file).expect("removes");
    run(&["--home", &h, "report"]);
    assert!(home.0.join("report.html").exists());
    assert!(run(&["--home", &h, "purge", "--yes"]).status.success());
    assert!(!home.0.join("report.html").exists());
    assert!(!home.0.join("report.md").exists());
}

/// Run `argv` (an instruction's command, without the binary) as an aside.
fn argv(v: &Value) -> Vec<String> {
    serde_json::from_value::<Vec<String>>(v.clone()).expect("argv")[1..].to_vec()
}

#[test]
fn account_pages_and_a_checked_revoke_stay_within_budget() {
    let mut s = AgentSession::new("pages");
    s.call(&["next"], None);
    s.call(&["answer", "consent", "yes"], None);
    let i = s.call(&["next"], None);
    let options: Vec<&str> = i["options"]
        .as_array()
        .expect("options")
        .iter()
        .map(|o| o["value"].as_str().expect("value"))
        .collect();
    assert_eq!(options, ["gmail", "connected_apps"]);
    s.call(&["answer", "sources", "gmail,connected_apps"], None);
    s.run_searches(sweep_file);

    // The four pages, read in the user's browser. Google lists two apps
    // and a device; Microsoft asks to sign in.
    let mut page_bytes = 0;
    for (kind, status, names) in [
        (
            "google_connections",
            "read",
            vec!["Example Notes", "Example Planner"],
        ),
        ("google_devices", "read", vec!["Windows"]),
        ("microsoft_apps", "sign_in", vec![]),
        ("microsoft_devices", "sign_in", vec![]),
    ] {
        let (i, bytes) = s.call_aside(&["next"], None);
        assert_eq!(
            (i["do"].as_str(), i["kind"].as_str()),
            (Some("browser_read"), Some(kind)),
            "{i}"
        );
        let items: Vec<Value> = names
            .iter()
            .map(|n| serde_json::json!({ "name": n }))
            .collect();
        let input = serde_json::json!({
            "schema": "accountsweep.ingest.page_items.v1",
            "kind": kind,
            "status": status,
            "items": items,
        })
        .to_string();
        let args = argv(&i["ingest_with"]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (reply, reply_bytes) = s.call_aside(&args, Some(&input));
        assert_eq!(reply["ok"], true, "{reply}");
        page_bytes += bytes + reply_bytes;
    }
    assert!(
        page_bytes <= PAGES_BUDGET_BYTES,
        "pages: {page_bytes} bytes"
    );

    seed_catalog(&s.home);
    s.call(&["next"], None);
    s.call(&["breaches"], None);
    let i = s.call(&["next"], None);
    assert_eq!(i["phase"], "review");
    let mut reply = argv(&i["answer_with"]);
    reply.push("suggested".into());
    let args: Vec<&str> = reply.iter().map(String::as_str).collect();
    assert_eq!(s.call(&args, None)["data"]["items"], 3);
    s.call(&["answer", "approve_confirm", "yes"], None);

    // 1) The shop's logout.
    let (card, _) = s.call_aside(&["next"], None);
    assert_eq!(card["do"], "browser_act", "{card}");
    assert!(card.get("items").is_none(), "{card}");
    let mut args = argv(&card["report_with"]);
    args.push("done_user_confirmed".into());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(s.call_aside(&args, None).0["ok"], true);

    // 2) and 3) The two revokes, on the same page: one card. Example
    // Notes' is done, then checked; Example Planner's is skipped.
    let (card, card_bytes) = s.call_aside(&["next"], None);
    assert_eq!(card["do"], "browser_act", "{card}");
    let items: Vec<String> = card["items"]
        .as_array()
        .expect("a card for both")
        .iter()
        .map(|v| v.as_str().expect("id").to_string())
        .collect();
    assert_eq!(items.len(), 2, "{card}");
    let mut group_bytes = card_bytes;
    for (item, result) in items.iter().zip(["done_user_confirmed", "skipped"]) {
        let mut args = argv(&card["report_with"]);
        args.extend([item.clone(), result.into()]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (reply, bytes) = s.call_aside(&args, None);
        assert_eq!(reply["ok"], true, "{reply}");
        group_bytes += bytes;
    }
    assert!(
        card_bytes <= GROUP_CARD_BUDGET_BYTES && group_bytes <= 2 * ITEM_BUDGET_BYTES,
        "group: card {card_bytes} bytes, with marks {group_bytes}"
    );
    let (check, check_bytes) = s.call_aside(&["next"], None);
    assert_eq!(
        (check["do"].as_str(), check["phase"].as_str()),
        (Some("browser_read"), Some("verify")),
        "{check}"
    );
    let args = argv(&check["ingest_with"]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let input = r#"{"schema":"accountsweep.ingest.page_items.v1","kind":"google_connections","status":"read","items":[{"name":"Example Planner"}]}"#;
    let (verdict, verdict_bytes) = s.call_aside(&args, Some(input));
    assert_eq!(
        verdict["data"]["verified"][0]["result"], "done_verified",
        "{verdict}"
    );
    assert!(
        check_bytes + verdict_bytes <= VERIFY_BUDGET_BYTES,
        "check: {} bytes",
        check_bytes + verdict_bytes
    );
    let i = s.call(&["next"], None);
    assert_eq!(i["phase"], "report");
    s.call(&["report"], None);
    let i = s.call(&["next"], None);
    let say = i["say"].as_str().expect("say");
    assert!(
        say.contains("Of the 3 steps you approved: 2 done (1 checked on the page), 1 skipped."),
        "{say}"
    );
}

#[test]
fn the_gmail_connection_is_off_until_the_user_sets_it_up() {
    let mut s = AgentSession::new("gmail-off");
    let status = s.call(&["auth", "status"], None);
    assert_eq!(status["data"]["gmail"], "none");
    assert_eq!(status["data"]["scanned"], false);
    assert_eq!(
        s.call(&["scan", "gmail"], None)["error"]["code"],
        "SIGN_IN_REQUIRED"
    );
    // Signing in is for the user's own terminal.
    let e = s.call(&["auth", "gmail"], None);
    assert_eq!(e["error"]["code"], "USAGE");
    assert_eq!(e["command"], "auth gmail");
    assert_eq!(s.call(&["purge", "--yes"], None)["data"]["deleted"], true);
}

//! The agent skill and the Claude Code plugin stay in step with the tool:
//! the skill covers every instruction, stop and result, its examples follow
//! the schemas, and the plugin's manifests point at it.

use std::fs;
use std::path::{Path, PathBuf};

use accountsweep_core::{recipes, schemas};
use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn json(path: &str) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn schema(name: &str) -> Value {
    serde_json::from_str(schemas::get(name).expect("schema").json).expect("JSON")
}

const SKILL: &str = "skill/accountsweep/SKILL.md";
const REFERENCES: [&str; 3] = [
    "skill/accountsweep/references/instructions.md",
    "skill/accountsweep/references/browser-read.md",
    "skill/accountsweep/references/browser-act.md",
];

#[test]
fn the_skill_handles_every_instruction_type() {
    let skill = read(SKILL);
    let next = schema("next.v1");
    for kind in next["properties"]["do"]["enum"].as_array().expect("enum") {
        let kind = kind.as_str().expect("text");
        assert!(
            skill
                .lines()
                .any(|l| l.starts_with(&format!("| `{kind}` |"))),
            "{SKILL} has no row for `{kind}`"
        );
    }
    for reference in REFERENCES {
        let name = reference
            .strip_prefix("skill/accountsweep/")
            .expect("prefix");
        assert!(skill.contains(&format!("]({name})")), "no link to {name}");
    }
}

#[test]
fn the_browser_reference_covers_every_stop_result_and_status() {
    let act = read(REFERENCES[2]);
    for reason in recipes::REASONS {
        assert!(act.contains(&format!("| `{reason}` |")), "{reason}");
    }
    for result in recipes::RESULTS {
        assert!(act.contains(&format!("`{result}`")), "{result}");
    }
    let page = schema("ingest-page-items.v1");
    let statuses = page["properties"]["status"]["enum"]
        .as_array()
        .expect("statuses");
    let doc = read(REFERENCES[1]);
    for status in statuses {
        let status = status.as_str().expect("text");
        assert!(doc.contains(&format!("| `{status}` |")), "{status}");
    }
}

/// Complete `next.v1` and page examples in the references are valid (the
/// ones shortened with "..." inside a list aren't JSON and are skipped).
#[test]
fn the_examples_follow_the_schemas() {
    let mut checked = 0;
    for reference in REFERENCES {
        let text = read(reference);
        for block in text.split("```").skip(1).step_by(2) {
            let Some(start) = block.find('{') else {
                continue;
            };
            let Some(end) = block.rfind('}') else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&block[start..=end]) else {
                continue;
            };
            let name = match value["schema"].as_str() {
                Some("accountsweep.next.v1") => "next.v1",
                Some("accountsweep.ingest.page_items.v1") => "ingest-page-items.v1",
                _ => continue,
            };
            let validator = jsonschema::draft202012::new(&schema(name)).expect("compiles");
            let errors: Vec<String> = validator
                .iter_errors(&value)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{reference}: {errors:?}\n{block}");
            checked += 1;
        }
    }
    assert!(checked >= 10, "only {checked} examples checked");
}

#[test]
fn the_plugin_ships_the_skill() {
    let plugin = json(".claude-plugin/plugin.json");
    let market = json(".claude-plugin/marketplace.json");
    assert_eq!(plugin["name"], "accountsweep");
    assert_eq!(market["plugins"][0]["name"], plugin["name"]);
    assert_eq!(market["plugins"][0]["source"], "./");
    let skills = plugin["skills"][0].as_str().expect("a skills folder");
    assert!(skills.starts_with("./"), "{skills}");
    assert!(
        root().join(skills).join("accountsweep/SKILL.md").is_file(),
        "{skills}"
    );
    assert!(read(SKILL).starts_with("---\nname: accountsweep\n"));
}

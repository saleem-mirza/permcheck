//! Hook-mode behavior (§2.1, §9.1): decision JSON on stdout, **always exit 0**,
//! and fail-closed to `deny` on every error path.

use assert_cmd::Command;
use std::io::Write;
use std::path::Path;

fn rules_file(json: &str) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    write!(f, "{json}").unwrap();
    f
}

const RULES: &str = r#"{"allow":["Bash(ls:*)","Read"],"deny":["Bash(aws:*)","Read(/**/.env*)"]}"#;

fn hook(rules: &Path, stdin: &str) -> assert_cmd::assert::Assert {
    Command::cargo_bin("permcheck")
        .unwrap()
        .arg("--hook")
        .arg("--rules")
        .arg(rules)
        .write_stdin(stdin)
        .assert()
}

#[test]
fn valid_event_emits_decision_and_exits_zero() {
    let f = rules_file(RULES);
    hook(
        f.path(),
        r#"{"tool_name":"Bash","tool_input":{"command":"aws s3 ls"},"cwd":"/repo"}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""hookEventName":"PreToolUse""#))
    .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn containment_limit_is_shared_by_bash_statements_even_with_default_deny() {
    // The first 499 attempts use prefix checks alone. The lower-ranked ask
    // is the only carve-out. Each statement fits, but together they exceed
    // the decision limit without exhausting any individual proof.
    let policy = serde_json::json!({
        "allow": vec!["Bash(* status)"; 499],
        "ask": ["Bash(git s*)"],
        "deny": vec!["Bash(git:*)"; 251]
    });
    let f = rules_file(&policy.to_string());
    hook(
        f.path(),
        r#"{"tool_name":"Bash","tool_input":{"command":"git status; git status"}}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""permissionDecision":"deny""#))
    .stdout(predicates::str::contains("statement 2 of 2"))
    .stdout(predicates::str::contains("blocked by a safety limit"));
}

#[test]
fn duplicate_key_is_judged_by_its_last_value() {
    // Claude Code's JSON.parse keeps the last `command`, so permcheck must judge
    // that one too; a first-wins parser would allow `ls` while `aws` runs.
    let f = rules_file(RULES);
    hook(
        f.path(),
        r#"{"tool_name":"Bash","tool_input":{"command":"ls","command":"aws s3 ls"}}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""permissionDecision":"deny""#))
    .stdout(predicates::str::contains("aws s3 ls"));
}

#[test]
fn unparseable_stdin_fails_closed() {
    let f = rules_file(RULES);
    hook(f.path(), "not json")
        .success()
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn oversized_stdin_fails_closed_before_json_parsing() {
    let f = rules_file(RULES);
    let padding = "x".repeat(1_048_576);
    let event =
        format!(r#"{{"tool_name":"Bash","tool_input":{{"command":"ls"}},"padding":"{padding}"}}"#);
    hook(f.path(), &event)
        .success()
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#))
        .stdout(predicates::str::contains("hook event exceeds"));
}

#[test]
fn missing_tool_name_fails_closed() {
    let f = rules_file(RULES);
    hook(f.path(), r#"{"tool_input":{"command":"ls"}}"#)
        .success()
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn missing_rules_arg_denies_but_exits_zero() {
    Command::cargo_bin("permcheck")
        .unwrap()
        .arg("--hook")
        .write_stdin(r#"{"tool_name":"Read","tool_input":{"file_path":"/x"}}"#)
        .assert()
        .success()
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn cwd_absolutizes_relative_path_to_deny() {
    // `.env` is relative; the event `cwd` absolutizes it into the `.env` deny.
    let f = rules_file(RULES);
    hook(
        f.path(),
        r#"{"tool_name":"Read","tool_input":{"file_path":".env"},"cwd":"/home/user"}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn empty_payload_tool_reports_tool_name_in_reason() {
    // A tool with no string payload: the reason uses the tool name, not a
    // trailing-space `allow: ` (§2.1).
    let f = rules_file(r#"{"allow":["TodoWrite"]}"#);
    hook(f.path(), r#"{"tool_name":"TodoWrite","tool_input":{}}"#)
        .success()
        .stdout(predicates::str::contains(
            r#""permissionDecisionReason":"allow: TodoWrite""#,
        ));
}

#[test]
fn missing_tool_input_does_not_match_a_wildcard_specifier() {
    let f = rules_file(r#"{"defaultMode":"ask","allow":["TodoWrite(*)"]}"#);
    hook(f.path(), r#"{"tool_name":"TodoWrite"}"#)
        .success()
        .stdout(predicates::str::contains(r#""permissionDecision":"ask""#))
        .stdout(predicates::str::contains(
            "ask: TodoWrite (no rule matched, defaultMode=ask)",
        ));
}

#[test]
fn unknown_mcp_tool_defaults_to_deny() {
    let f = rules_file(RULES);
    hook(
        f.path(),
        r#"{"tool_name":"mcp__db__query","tool_input":{"query":"SELECT 1"}}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn deeply_nested_substitution_denies_instead_of_crashing() {
    // A stack overflow aborts rather than unwinding, so `catch_unwind` cannot
    // turn it into deny and the hook would exit non-zero with no decision.
    // Driven through the real binary: test threads get a larger stack than `main`.
    let f = rules_file(RULES);
    let depth = 100_000;
    let command = format!("{}ls{}", "$(".repeat(depth), ")".repeat(depth));
    let event = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "cwd": "/repo",
    })
    .to_string();

    hook(f.path(), &event)
        .success()
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn ordinary_nesting_still_decides_normally() {
    // The guard must not disturb realistic nesting.
    let f = rules_file(RULES);
    hook(
        f.path(),
        r#"{"tool_name":"Bash","tool_input":{"command":"echo $(aws s3 ls)"},"cwd":"/repo"}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn extra_event_fields_are_tolerated() {
    // session_id / transcript_path / hook_event_name and friends are ignored.
    let f = rules_file(RULES);
    hook(
        f.path(),
        r#"{"session_id":"abc","transcript_path":"/t","hook_event_name":"PreToolUse",
            "tool_name":"Bash","tool_input":{"command":"ls -la"}}"#,
    )
    .success()
    .stdout(predicates::str::contains(r#""permissionDecision":"allow""#));
}

#[test]
fn an_undeliverable_decision_blocks_instead_of_failing_open() {
    // An unwritable stdout left the caller with no verdict: `println!` panicked
    // outside the `catch_unwind` and exited 101, which Claude Code lets through. It
    // now falls back to exit 2 (§2.1, §9.1); the dropped read end makes it certain.
    use std::process::{Command, Stdio};

    let f = rules_file(RULES);
    let mut child = Command::new(assert_cmd::cargo::cargo_bin("permcheck"))
        .arg("--hook")
        .arg("--rules")
        .arg(f.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take().expect("piped stdout"));
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(br#"{"tool_name":"Bash","tool_input":{"command":"ls -la"}}"#)
        .unwrap();

    let status = child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(2),
        "an undeliverable decision must block, not fail open"
    );
}

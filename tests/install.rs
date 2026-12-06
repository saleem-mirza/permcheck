//! End-to-end behavior of `permcheck --install` / `--uninstall`: settings.json
//! injection/removal, idempotency, scope selection, and error posture.

use assert_cmd::Command;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const RULES: &str = r#"{"allow":["Bash(ls:*)","Read"],"deny":["Bash(aws:*)"]}"#;

fn rules_file(dir: &Path) -> PathBuf {
    let p = dir.join("permcheck.json");
    let mut f = fs::File::create(&p).unwrap();
    write!(f, "{RULES}").unwrap();
    p
}

/// A `permcheck` invocation with `HOME`/`USERPROFILE` pinned to `home` and the
/// working directory set to `cwd`, so `--user` and `--project`/`--local` resolve
/// into the sandbox instead of the real machine.
fn cmd(home: &Path, cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("permcheck").unwrap();
    c.env("HOME", home)
        .env("USERPROFILE", home) // native-Windows home
        .env_remove("HOMEDRIVE")
        .env_remove("HOMEPATH")
        .current_dir(cwd);
    c
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The `command` string of the first permcheck PreToolUse hook, if present.
/// Windows-only: used to assert against the decoded command rather than raw JSON.
#[cfg(windows)]
fn permcheck_command(v: &serde_json::Value) -> Option<String> {
    v["hooks"]["PreToolUse"].as_array()?.iter().find_map(|g| {
        g["hooks"].as_array()?.iter().find_map(|h| {
            let c = h.get("command").and_then(|c| c.as_str())?;
            (c.contains("permcheck") && c.contains("--hook")).then(|| c.to_string())
        })
    })
}

fn has_permcheck_hook(v: &serde_json::Value) -> bool {
    v["hooks"]["PreToolUse"]
        .as_array()
        .map(|groups| {
            groups.iter().any(|g| {
                g["hooks"].as_array().is_some_and(|inner| {
                    inner.iter().any(|h| {
                        h.get("command")
                            .and_then(|c| c.as_str())
                            .is_some_and(|c| c.contains("permcheck") && c.contains("--hook"))
                    })
                })
            })
        })
        .unwrap_or(false)
}

#[test]
fn install_user_creates_settings_and_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);

    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);

    let settings = home.join(".claude").join("settings.json");
    assert!(settings.exists());
    let v = read_json(&settings);
    assert!(has_permcheck_hook(&v));

    // The rules file is copied to the canonical location under .claude/, and the
    // hook references THAT path (not the user's source path).
    let dest = home.join(".claude").join("permcheck.json");
    assert!(dest.exists());
    assert_eq!(fs::read(&dest).unwrap(), fs::read(&rules).unwrap());
    #[cfg(not(windows))]
    {
        // POSIX paths have no backslashes, so the escaped-quote substring appears
        // verbatim in the raw JSON text.
        let s = fs::read_to_string(&settings).unwrap();
        assert!(s.contains(&format!("--rules \\\"{}\\\"", dest.display())));
    }
    #[cfg(windows)]
    {
        // The JSON escapes each path backslash (`\` -> `\\`), so scanning raw text
        // for the single-backslash path fails. Assert against the decoded command.
        let command = permcheck_command(&v).expect("permcheck hook command present");
        assert!(command.contains(&format!("--rules \"{}\"", dest.display())));
    }

    // Second install is a no-op: identical dest + wired hook → "already configured".
    let before = fs::read_to_string(&settings).unwrap();
    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0)
        .stdout(predicates::str::contains("already configured"));
    assert_eq!(before, fs::read_to_string(&settings).unwrap());
}

#[test]
fn install_project_and_local_scopes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let proj = tempfile::tempdir().unwrap();
    let rules = rules_file(proj.path());

    cmd(home, proj.path())
        .args(["--install", "--project", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);
    assert!(has_permcheck_hook(&read_json(
        &proj.path().join(".claude").join("settings.json")
    )));
    // Project scope seeds ./.claude/permcheck.json.
    assert!(proj.path().join(".claude").join("permcheck.json").exists());

    cmd(home, proj.path())
        .args(["--install", "--local", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);
    assert!(has_permcheck_hook(&read_json(
        &proj.path().join(".claude").join("settings.local.json")
    )));
    // Local scope uses the .local variant, distinct from the project file above.
    assert!(
        proj.path()
            .join(".claude")
            .join("permcheck.local.json")
            .exists()
    );
}

#[test]
fn install_without_rules_seeds_starter() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    cmd(home, home)
        .arg("--install")
        .assert()
        .code(0)
        .stdout(predicates::str::contains("starter"));

    // A starter rules file lands at the canonical location and the hook wires to it.
    let dest = home.join(".claude").join("permcheck.json");
    assert!(dest.exists());
    assert!(has_permcheck_hook(&read_json(
        &home.join(".claude").join("settings.json")
    )));

    // The seeded starter loads and enforces its minimal safe deny list.
    let event = r#"{"tool_name":"Bash","tool_input":{"command":"sudo rm -rf /"}}"#;
    cmd(home, home)
        .args(["--hook", "--rules"])
        .arg(&dest)
        .write_stdin(event)
        .assert()
        .code(0)
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn install_refuses_to_overwrite_differing_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);

    // First install copies the rules to the canonical dest.
    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);
    let dest = home.join(".claude").join("permcheck.json");
    let settings = home.join(".claude").join("settings.json");
    let dest_before = fs::read(&dest).unwrap();
    let settings_before = fs::read_to_string(&settings).unwrap();

    // Change the source and re-install: must refuse and touch nothing.
    let mut f = fs::File::create(&rules).unwrap();
    write!(f, r#"{{"allow":["Bash(ls:*)"]}}"#).unwrap();
    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("differs"));
    assert_eq!(dest_before, fs::read(&dest).unwrap());
    assert_eq!(settings_before, fs::read_to_string(&settings).unwrap());
}

#[test]
fn install_seed_reuses_existing_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let dest = home.join(".claude").join("permcheck.json");
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(&dest, RULES).unwrap();
    let before = fs::read(&dest).unwrap();

    // Auto-seed with an existing canonical file reuses it, never overwriting.
    cmd(home, home)
        .arg("--install")
        .assert()
        .code(0)
        .stdout(predicates::str::contains("Using existing rules"));
    assert_eq!(before, fs::read(&dest).unwrap());
    assert!(has_permcheck_hook(&read_json(
        &home.join(".claude").join("settings.json")
    )));
}

#[test]
fn install_rules_pointing_at_dest_is_safe() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let dest = home.join(".claude").join("permcheck.json");
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(&dest, RULES).unwrap();

    // Passing --rules pointing at the canonical file itself must not corrupt it.
    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&dest)
        .assert()
        .code(0);
    assert_eq!(fs::read_to_string(&dest).unwrap(), RULES);
    assert!(has_permcheck_hook(&read_json(
        &home.join(".claude").join("settings.json")
    )));
}

#[test]
fn install_with_bad_rules_is_config_error() {
    let tmp = tempfile::tempdir().unwrap();
    cmd(tmp.path(), tmp.path())
        .args(["--install", "--rules", "/does/not/exist.json"])
        .assert()
        .code(3);
}

#[test]
fn install_and_uninstall_preserve_unrelated_content() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);

    // Pre-existing settings with an unrelated key and a foreign PreToolUse hook.
    let claude = home.join(".claude");
    fs::create_dir_all(&claude).unwrap();
    let settings = claude.join("settings.json");
    fs::write(
        &settings,
        r#"{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-own-linter"}]}]}}"#,
    )
    .unwrap();

    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);
    let v = read_json(&settings);
    assert_eq!(v["model"], "opus");
    assert!(has_permcheck_hook(&v));
    assert!(
        fs::read_to_string(&settings)
            .unwrap()
            .contains("my-own-linter")
    );

    // Uninstall drops only the permcheck hook; the linter and model survive.
    cmd(home, home).arg("--uninstall").assert().code(0);
    let v = read_json(&settings);
    assert!(!has_permcheck_hook(&v));
    assert_eq!(v["model"], "opus");
    assert!(
        fs::read_to_string(&settings)
            .unwrap()
            .contains("my-own-linter")
    );
}

#[test]
fn uninstall_on_missing_file_is_noop_success() {
    let tmp = tempfile::tempdir().unwrap();
    cmd(tmp.path(), tmp.path())
        .arg("--uninstall")
        .assert()
        .code(0)
        .stdout(predicates::str::contains("nothing to uninstall"));
}

#[test]
fn install_and_uninstall_are_mutually_exclusive() {
    let tmp = tempfile::tempdir().unwrap();
    cmd(tmp.path(), tmp.path())
        .args(["--install", "--uninstall"])
        .assert()
        .code(3);

    let target = tmp.path().join("seeded.json");
    let init = format!("--init-rules={}", target.display());
    cmd(tmp.path(), tmp.path())
        .args(["--install", init.as_str()])
        .assert()
        .code(3);
    assert!(!target.exists());
}

#[test]
fn installed_hook_command_actually_decides() {
    // The baked command should run permcheck in hook mode and produce a decision.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);

    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);

    // Drive `--hook` directly with the same rules the install baked in.
    let event = r#"{"tool_name":"Bash","tool_input":{"command":"aws s3 rm s3://x"}}"#;
    cmd(home, home)
        .args(["--hook", "--rules"])
        .arg(&rules)
        .write_stdin(event)
        .assert()
        .code(0)
        .stdout(predicates::str::contains(r#""permissionDecision":"deny""#));
}

#[test]
fn install_refuses_to_repoint_noncanonical_hook() {
    // Simulate a legacy install whose hook points at a non-canonical rules path
    // (the pre-canonical-dest behavior). A bare `--install` must refuse rather
    // than silently re-point the hook and abandon that policy file.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);

    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);

    let settings = home.join(".claude").join("settings.json");
    let dest = home.join(".claude").join("permcheck.json");
    // Rewrite the baked command to a bogus path. Mutate the parsed JSON, not the
    // raw text, so this is independent of platform escaping: on Windows a raw
    // `dest.display()` replace would miss the escaped backslashes.
    let mut v = read_json(&settings);
    for group in v["hooks"]["PreToolUse"].as_array_mut().unwrap() {
        for h in group["hooks"].as_array_mut().unwrap() {
            let c = h["command"].as_str().unwrap();
            if c.contains("permcheck") && c.contains("--hook") {
                h["command"] =
                    serde_json::json!("permcheck --hook --rules \"/custom/policy.json\"");
            }
        }
    }
    let rewired = serde_json::to_string_pretty(&v).unwrap();
    fs::write(&settings, &rewired).unwrap();
    let dest_before = fs::read(&dest).unwrap();

    cmd(home, home)
        .arg("--install")
        .assert()
        .code(3)
        .stderr(predicates::str::contains("re-point"));

    // Nothing touched: the settings and canonical rules file are byte-identical.
    assert_eq!(rewired, fs::read_to_string(&settings).unwrap());
    assert_eq!(dest_before, fs::read(&dest).unwrap());
}

#[test]
fn install_refuses_to_repoint_hand_wired_hook_in_every_spelling() {
    // A hand-wired hook may write the rules path unquoted, or pass it with `=`
    // as the binary itself accepts. The guard must see every spelling, or
    // `--install` silently abandons that policy.
    for command in [
        "/opt/bin/permcheck --hook --rules /etc/team-policy.json",
        "/opt/bin/permcheck --hook --rules=/etc/team-policy.json",
        r#"/opt/bin/permcheck --hook --rules="/etc/team-policy.json""#,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let settings_dir = home.join(".claude");
        fs::create_dir_all(&settings_dir).unwrap();
        let settings = settings_dir.join("settings.json");

        let hand_wired = serde_json::json!({
            "hooks": { "PreToolUse": [
                { "matcher": "*", "hooks": [
                    { "type": "command", "command": command }
                ] }
            ] }
        });
        let before = serde_json::to_string_pretty(&hand_wired).unwrap();
        fs::write(&settings, &before).unwrap();

        cmd(home, home)
            .arg("--install")
            .assert()
            .code(3)
            .stderr(predicates::str::contains("/etc/team-policy.json"))
            .stderr(predicates::str::contains("re-point"));

        assert_eq!(before, fs::read_to_string(&settings).unwrap(), "{command}");
    }
}

#[test]
fn install_rules_flag_without_value_errors() {
    // A dangling `--rules` (no path) is a usage error, not a request to seed.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    cmd(home, home)
        .args(["--install", "--rules"])
        .assert()
        .code(3)
        .stderr(predicates::str::contains("requires a path"));

    // No starter was seeded and no hook was wired.
    assert!(!home.join(".claude").join("permcheck.json").exists());
    assert!(!home.join(".claude").join("settings.json").exists());
}

#[test]
fn install_rules_does_not_swallow_flag() {
    // `--rules` followed by a flag must not treat the flag as the path; it is a
    // dangling `--rules` → clean usage error, not a "cannot load --user" failure.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    cmd(home, home)
        .args(["--install", "--rules", "--user"])
        .assert()
        .code(3)
        .stderr(predicates::str::contains("requires a path"));
}

#[test]
fn init_rules_accepts_equals_form() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("seeded.json");

    cmd(dir.path(), dir.path())
        .arg(format!("--init-rules={}", target.display()))
        .assert()
        .code(0)
        .stdout(predicates::str::contains("Wrote starter rules"));

    let text = fs::read_to_string(&target).unwrap();
    permcheck::RuleSet::load_str(&text).unwrap();
}

#[test]
fn init_rules_rejects_empty_equals_value() {
    let dir = tempfile::tempdir().unwrap();

    cmd(dir.path(), dir.path())
        .arg("--init-rules=")
        .assert()
        .code(3);

    assert!(!dir.path().join("permcheck.json").exists());
}

#[test]
fn install_rejects_shell_active_project_path_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project$(printf injected)");
    fs::create_dir(&project).unwrap();

    cmd(dir.path(), &project)
        .args(["--install", "--project"])
        .assert()
        .code(3)
        .stderr(predicates::str::contains("cannot be safely embedded"));

    assert!(!project.join(".claude").exists());
}

// The policy writers create and never replace, which an `exists()` check cannot
// give: a file appearing between the answer and the write gets overwritten. These
// drive real concurrent processes, so only a binding write passes.
#[test]
fn concurrent_init_rules_produces_exactly_one_winner() {
    use std::process::{Command as Proc, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("permcheck.json");
    let bin = assert_cmd::cargo::cargo_bin("permcheck");

    // Enough racers that the create-then-write window would be hit if it existed.
    let children: Vec<_> = (0..16)
        .map(|_| {
            Proc::new(&bin)
                .arg("--init-rules")
                .arg(&target)
                .current_dir(dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();

    let mut winners = 0;
    let mut refusals = 0;
    for child in children {
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            winners += 1;
        } else {
            assert_eq!(out.status.code(), Some(3), "expected a config-error exit");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("refusing to overwrite"),
                "unexpected stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            refusals += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one process may create the file");
    assert_eq!(refusals, 15);

    // The survivor is a whole, loadable policy, not a partially written one.
    let text = fs::read_to_string(&target).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["permissions"]["defaultMode"], "ask");
    permcheck::RuleSet::load_str(&text).unwrap();
}

// Smoke test for the `--install` seeding path. Weaker than the test above by
// construction: every racer writes byte-identical content, so only a torn or
// missing file fails. It still guards that concurrent installs leave one policy.
#[test]
fn concurrent_install_seeds_the_rules_file_once() {
    use std::process::{Command as Proc, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let bin = assert_cmd::cargo::cargo_bin("permcheck");

    let children: Vec<_> = (0..8)
        .map(|_| {
            Proc::new(&bin)
                .arg("--install")
                .env("HOME", home)
                .env("USERPROFILE", home)
                .env_remove("HOMEDRIVE")
                .env_remove("HOMEPATH")
                .current_dir(home)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let _ = child.wait_with_output().unwrap();
    }

    // However the runs interleaved, the seeded policy is one intact file.
    let seeded = home.join(".claude").join("permcheck.json");
    let text = fs::read_to_string(&seeded).unwrap();
    permcheck::RuleSet::load_str(&text).unwrap();
}

#[cfg(unix)]
#[test]
fn install_and_uninstall_write_through_a_symlinked_settings_file() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // A dotfiles setup: `~/.claude/settings.json` links into another directory.
    // Renaming over the link used to replace it with a detached 0644 copy, so
    // the real file never received the hook.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);
    let dotfiles = home.join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();
    let real = dotfiles.join("settings.json");
    fs::write(&real, r#"{"model":"opus"}"#).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    let link = home.join(".claude").join("settings.json");
    symlink("../dotfiles/settings.json", &link).unwrap();

    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(0);

    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let v = read_json(&real);
    assert!(has_permcheck_hook(&v));
    assert_eq!(v["model"], "opus");
    let mode = fs::metadata(&real).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // No temp file is left beside either the link or the target.
    for dir in [home.join(".claude"), dotfiles.clone()] {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().contains("permcheck-tmp"),
                "{name:?}"
            );
        }
    }

    cmd(home, home).arg("--uninstall").assert().code(0);
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!has_permcheck_hook(&read_json(&real)));
    let mode = fs::metadata(&real).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(unix)]
#[test]
fn install_refuses_a_dangling_settings_symlink() {
    use std::os::unix::fs::symlink;

    // A link whose target is missing is left alone: replacing it with a regular
    // file would silently detach the user's setup.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);
    fs::create_dir_all(home.join(".claude")).unwrap();
    let link = home.join(".claude").join("settings.json");
    symlink("../missing/settings.json", &link).unwrap();

    cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("does not exist"));
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // Refused before the rules step, so no orphaned policy file is left behind.
    assert!(!home.join(".claude").join("permcheck.json").exists());
}

#[cfg(unix)]
#[test]
fn a_failed_write_past_a_symlink_names_the_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // A home-manager setup links settings.json into a read-only store. The write
    // fails there, so the error must name the store file, not just the link.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let rules = rules_file(home);
    let store = home.join("store");
    fs::create_dir_all(&store).unwrap();
    let real = store.join("settings.json");
    fs::write(&real, "{}").unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o555)).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    symlink(&real, home.join(".claude").join("settings.json")).unwrap();

    let assert = cmd(home, home)
        .args(["--install", "--rules"])
        .arg(&rules)
        .assert();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();
    // Root ignores the directory mode, so there is no failure to inspect.
    if fs::read_to_string(&real).unwrap() != "{}" {
        return;
    }
    assert
        .code(3)
        .stderr(predicates::str::contains(real.display().to_string()));
}

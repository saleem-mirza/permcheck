//! Rule-driven command-form normalization (§8.2).

use std::borrow::Cow;

use crate::engine;
use crate::matcher::WorkBudget;
use crate::rules::RuleSet;
use crate::types::Tier;

use super::prefix::{command_name, is_assignment, name_eq, strip_env_assignments};
use super::tokenize::{ShellWord, dequote_words, shell_words};

/// The normalization pipeline behind the identity forms (§8 step 2). Each stage
/// runs on the previous stage's output and every intermediate spelling is kept:
/// composing matters, since quoting hides every later stage's marker.
const STAGES: [fn(&str) -> Option<String>; 5] = [
    strip_shell_quoting,
    assignment_stripped_form,
    collapse_whitespace,
    basename_command,
    git_subcommand_form,
];

/// Upper bound on identity forms: the raw unit, one per pipeline stage, and the
/// two off-chain forms ([`command_basename_form`], [`folded_command_form`]).
const MAX_FORMS: usize = STAGES.len() + 3;

/// The identity forms of one unit (§8 step 2): every spelling decided together
/// with the raw command, plus the index of the fully-normalized one.
pub(super) struct Forms<'a> {
    forms: [Cow<'a, str>; MAX_FORMS],
    len: usize,
    canonical: usize,
}

impl<'a> Forms<'a> {
    /// The spellings to decide together, so a matching allow still wins (§6.3).
    fn candidates(&self) -> &[Cow<'a, str>] {
        &self.forms[..self.len]
    }

    /// The end of the pipeline: the unit with every disguise this engine knows
    /// how to remove taken off. Escalation forms and wrapper peeling read this,
    /// so they see through a disguise the raw string still wears.
    pub(super) fn canonical(&self) -> &str {
        self.forms[self.canonical].as_ref()
    }

    /// The unit exactly as it arrived, before any stage ran. Only the Windows
    /// path form reads this, to recover a `\` the quoting stage consumed as an
    /// escape.
    fn raw(&self) -> &str {
        self.forms[0].as_ref()
    }

    /// Record a stage's output and make it the spelling the next stage reads. A
    /// form already present is reused rather than duplicated, which keeps the
    /// candidate list free of repeats when two stages converge.
    fn push(&mut self, form: String) {
        if let Some(existing) = self.forms[..self.len]
            .iter()
            .position(|known| known.as_ref() == form.as_str())
        {
            self.canonical = existing;
            return;
        }
        debug_assert!(
            self.len < MAX_FORMS,
            "one form per stage, the raw unit, and the off-chain form"
        );
        if self.len < MAX_FORMS {
            self.forms[self.len] = Cow::Owned(form);
            self.canonical = self.len;
            self.len += 1;
        }
    }

    /// Add a candidate that sits **off** the pipeline, leaving `canonical` where
    /// the chain left it. Used by [`command_basename_form`], whose output is an
    /// alternative reading of the unit rather than a further reduction of it.
    fn push_off_chain(&mut self, form: String) {
        let keep = self.canonical;
        self.push(form);
        self.canonical = keep;
    }
}

/// Run the normalization pipeline over one (already env-stripped) unit.
pub(super) fn identity_forms(cmd: &str) -> Forms<'_> {
    let mut forms = Forms {
        forms: std::array::from_fn(|_| Cow::Borrowed("")),
        len: 1,
        canonical: 0,
    };
    forms.forms[0] = Cow::Borrowed(cmd);
    for stage in STAGES {
        let next = stage(forms.canonical());
        if let Some(next) = next {
            forms.push(next);
        }
    }
    // Read the raw unit, not the chain: its parsed word boundaries preserve an
    // executable path containing spaces after the quote-removal stage runs.
    if let Some(basenamed) = command_basename_form(cmd) {
        forms.push_off_chain(basenamed);
    }
    if let Some(folded) = folded_command_form(cmd) {
        forms.push_off_chain(folded);
    }
    forms
}

/// Keep a safety denial distinct even when the default tier is also deny.
type Verdict<'a> = (Tier, engine::Clause<'a>);

/// The verdict for a single unit against the Bash matchers, taking the rule set's
/// `defaultMode` fall-back when nothing matches.
pub(super) fn unit_tier<'a>(
    rs: &'a RuleSet,
    forms: &Forms<'_>,
    cwd: Option<&str>,
    budget: &mut WorkBudget,
) -> Verdict<'a> {
    let mut verdict = engine::decide_hit(rs, "Bash", forms.candidates(), budget)
        .unwrap_or((rs.default_tier, engine::Clause::FallBack(rs.default_tier)));

    // Escalation forms (§8 step 2) are each decided on their own and only ever
    // raise the verdict. They read the canonical spelling, so a quoted or padded
    // command reaches its flag and interpreter rules the same as a bare one.
    let canonical = forms.canonical();
    if verdict.0 != Tier::Deny {
        for_each_flag_candidate(canonical, |candidate| {
            raise(rs, &mut verdict, candidate, budget)
        });
    }
    if verdict.0 != Tier::Deny
        && let Some(candidate) = inline_exec_candidate(canonical)
    {
        raise(rs, &mut verdict, &candidate, budget);
    }
    if verdict.0 != Tier::Deny {
        for_each_path_candidate(forms.raw(), cwd, |candidate| {
            raise(rs, &mut verdict, candidate, budget)
        });
    }
    if verdict.0 != Tier::Deny
        && let Some(candidate) = quoted_whitespace_form(forms.raw())
    {
        raise(rs, &mut verdict, &candidate, budget);
    }
    verdict
}

/// Stands in for whitespace inside one shell word. Any byte that does not end a
/// token would do; a control character keeps it from meeting a rule's literal.
const IN_WORD_SPACE: char = '\u{1f}';

/// The unit as the shell splits it into words, with whitespace inside a quoted
/// word replaced so a slot `*` sees that word as the one token it is (§6.5).
/// `aws "x y" delete-bucket` has three words, but every other form shows the
/// slot two, so `Bash(aws * delete-*)` matched none of them. An escalation form:
/// it only raises, so it can add a deny or ask and never widen an allow. `None`
/// when no word holds whitespace, which is the common case.
fn quoted_whitespace_form(cmd: &str) -> Option<String> {
    let words: Vec<ShellWord> = shell_words(cmd)
        .into_iter()
        .filter(|word| word.redirect.is_none())
        .collect();
    if !words.iter().any(|word| word.value.contains([' ', '\t'])) {
        return None;
    }
    let command = words.iter().position(|word| !is_assignment(&word.value))?;
    let mut out = String::with_capacity(cmd.len());
    for (i, word) in words[command..].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let value = if i == 0 {
            command_name(&word.value)
        } else {
            &word.value
        };
        out.extend(value.chars().map(|c| match c {
            ' ' | '\t' => IN_WORD_SPACE,
            c => c,
        }));
    }
    Some(out)
}

/// Decide one escalation candidate and fold it in, never lowering the verdict
/// (§8 step 2). Returns false once `deny` is reached, so the caller stops. The
/// clause is replaced only on a strict raise, keeping the cause that set the tier.
fn raise<'a>(
    rs: &'a RuleSet,
    verdict: &mut Verdict<'a>,
    candidate: &str,
    budget: &mut WorkBudget,
) -> bool {
    if verdict.0 != Tier::Deny
        && let Some((tier, clause)) = engine::decide_hit(rs, "Bash", &[candidate], budget)
        && tier > verdict.0
    {
        *verdict = (tier, clause);
    }
    verdict.0 != Tier::Deny
}

/// The unit's command word reduced to [`command_name`], the word as parsed, and
/// where the rest of the unit starts. Reads the raw unit (§8 step 2), whose
/// parsed boundaries preserve an executable path containing spaces.
fn command_word(cmd: &str) -> Option<(String, String, usize)> {
    let command = shell_words(cmd)
        .into_iter()
        .filter(|word| word.redirect.is_none())
        .find(|word| !is_assignment(&word.value))?;
    let base = command_name(&command.value).to_string();
    (!base.is_empty()).then_some((base, command.value, command.range.end))
}

/// Reduce a leading executable path to its basename from the parsed first shell
/// word (§8 step 2). Runs **off** the [`STAGES`] chain: at the front it would
/// drop the full-path spelling a deny relies on, failing open.
fn command_basename_form(cmd: &str) -> Option<String> {
    let (base, value, rest) = command_word(cmd)?;
    if base == value {
        return None;
    }
    Some(format!("{base}{}", &cmd[rest..]))
}

/// The command word folded to lower case, which on Windows names the same
/// executable (`RM.EXE` and `rm`). `None` on POSIX, where names are byte-exact,
/// and when the word is already folded. Arguments keep their case on both:
/// only executable resolution is case-insensitive, `git PUSH` is not `git push`.
fn folded_command_form(cmd: &str) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let (base, _, rest) = command_word(cmd)?;
    let folded = base.to_ascii_lowercase();
    (folded != base).then(|| format!("{folded}{}", &cmd[rest..]))
}

/// Remove shell quoting and escaping: `"sudo" rm`, `su"do" rm`, `\sudo rm`, and
/// `$'sudo' rm` all reduce to `sudo rm`. Covers the whole unit, not just the
/// command word, since a rule names argument text too. `$'…'` is not decoded.
fn strip_shell_quoting(cmd: &str) -> Option<String> {
    dequote_words(cmd)
}

/// The unit with leading `NAME=value` environment assignments removed, for the
/// ones that were hidden behind quoting (`"FOO=bar" sudo …`) and so survived the
/// strip [`super::decide_bash`] applies to the raw unit.
fn assignment_stripped_form(cmd: &str) -> Option<String> {
    let stripped = strip_env_assignments(cmd);
    (stripped != cmd).then(|| stripped.to_string())
}

/// Git global options placed before the subcommand that consume a value.
const GIT_VALUE_OPTS: &[&str] = &[
    "-c",
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--exec-path",
];

/// Expose a git subcommand hidden behind leading global options.
fn git_subcommand_form(cmd: &str) -> Option<String> {
    let after = cmd
        .trim_start()
        .strip_prefix("git")?
        .strip_prefix([' ', '\t'])?;
    let tokens: Vec<&str> = after.split_ascii_whitespace().collect();
    let mut i = 0;
    let mut peeled = false;
    while let Some(&tok) = tokens.get(i) {
        if !tok.starts_with('-') {
            break;
        }
        peeled = true;
        i += if GIT_VALUE_OPTS.contains(&tok) { 2 } else { 1 };
    }
    if !peeled || i >= tokens.len() {
        return None;
    }
    Some(format!("git {}", tokens[i..].join(" ")))
}

/// An interpreter and the option forms that make it execute caller-supplied
/// code: inline source (`-c`, `-e`) or a named module (`-m`).
struct Interp {
    name: &'static str,
    /// Flags whose canonical form is the flag alone (`python -c`).
    short: &'static [u8],
    /// Flags whose value belongs in the canonical form, because the rule names
    /// it (`python -m http.server`).
    value_short: &'static [u8],
    long: &'static [(&'static str, &'static str)],
    subcommand: &'static [&'static str],
}

impl Interp {
    const fn new(name: &'static str, short: &'static [u8]) -> Self {
        Interp {
            name,
            short,
            value_short: b"",
            long: &[],
            subcommand: &[],
        }
    }

    const fn value_short(mut self, flags: &'static [u8]) -> Self {
        self.value_short = flags;
        self
    }

    const fn long(mut self, forms: &'static [(&'static str, &'static str)]) -> Self {
        self.long = forms;
        self
    }

    const fn subcommand(mut self, names: &'static [&'static str]) -> Self {
        self.subcommand = names;
        self
    }
}

const NODE_LONG: &[(&str, &str)] = &[("--eval", "-e"), ("--print", "-p")];

const INTERPRETERS: &[Interp] = &[
    Interp::new("python", b"c").value_short(b"m"),
    Interp::new("python2", b"c").value_short(b"m"),
    Interp::new("python3", b"c").value_short(b"m"),
    Interp::new("pypy", b"c").value_short(b"m"),
    Interp::new("pypy3", b"c").value_short(b"m"),
    Interp::new("perl", b"eE"),
    Interp::new("perl5", b"eE"),
    Interp::new("ruby", b"e"),
    Interp::new("node", b"ep").long(NODE_LONG),
    Interp::new("nodejs", b"ep").long(NODE_LONG),
    Interp::new("bun", b"e").long(&[("--eval", "-e")]),
    Interp::new("deno", b"").subcommand(&["eval"]),
    Interp::new("php", b"r"),
    Interp::new("lua", b"e"),
    Interp::new("luajit", b"e"),
    Interp::new("Rscript", b"e"),
];

/// The canonical inline-code form for a known interpreter invocation. A
/// value-taking flag keeps its value, so `python3 -mhttp.server` and
/// `python3 -m http.server` both reach `python3 -m http.server`.
fn inline_exec_candidate(cmd: &str) -> Option<String> {
    let mut toks = cmd.split_ascii_whitespace().peekable();
    let name = command_name(toks.next()?);
    let interp = INTERPRETERS.iter().find(|i| name_eq(i.name, name))?;
    while let Some(tok) = toks.next() {
        if tok == "--" {
            break;
        }
        let b = tok.as_bytes();
        if b.first() != Some(&b'-') {
            if interp.subcommand.contains(&tok) {
                return Some(format!("{} {tok}", interp.name));
            }
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--") {
            let head = rest.split('=').next().unwrap_or(rest);
            for &(long, canon) in interp.long {
                if long.strip_prefix("--") == Some(head) {
                    return Some(format!("{} {canon}", interp.name));
                }
            }
            continue;
        }
        // The first code-executing flag in the cluster decides the canonical
        // form, bundled (`-We`) or with an attached value (`-mhttp.server`).
        for (offset, &c) in b[1..].iter().enumerate() {
            if interp.short.contains(&c) {
                return Some(format!("{} -{}", interp.name, c as char));
            }
            if interp.value_short.contains(&c) {
                // The value follows the flag in this token, or is the next token.
                let attached = &tok[2 + offset..];
                let value = if attached.is_empty() {
                    toks.peek().copied()
                } else {
                    Some(attached)
                };
                return value.map(|value| format!("{} -{} {value}", interp.name, c as char));
            }
            if !c.is_ascii_alphanumeric() {
                break;
            }
        }
    }
    None
}

/// Visit the command with every path operand resolved to the path it really names
/// (§7.2, §8 step 2). An escalation form on purpose: decided on its own it cannot
/// be carved out by an allow that matched the raw spelling.
fn for_each_path_candidate(cmd: &str, cwd: Option<&str>, mut visit: impl FnMut(&str) -> bool) {
    let mut seen = Vec::new();
    let raw_windows = (cfg!(windows) && cmd.contains('\\')).then_some(true);
    for windows_raw in std::iter::once(false).chain(raw_windows) {
        if let Some(candidate) = resolved_command(cmd, cwd, windows_raw) {
            if seen.contains(&candidate) {
                continue;
            }
            if !visit(&candidate) {
                return;
            }
            seen.push(candidate);
        }
    }
}

/// Rebuild one command with path-bearing operands resolved. Unchanged words are
/// dequoted from the same lexical pass, while the command word is reduced to its
/// basename so a path-qualified executable still reaches ordinary Bash rules.
fn resolved_command(cmd: &str, cwd: Option<&str>, windows_raw: bool) -> Option<String> {
    let words = shell_words(cmd);
    let command = words
        .iter()
        .enumerate()
        .filter(|(_, word)| word.redirect.is_none())
        .find(|(_, word)| !is_assignment(&word.value))
        .map(|(i, _)| i)?;

    let mut replacements: Vec<Option<String>> = vec![None; words.len()];
    let mut changed = false;
    for (i, word) in words.iter().enumerate().skip(command + 1) {
        if word.redirect.is_some() {
            continue;
        }
        let reading = word_reading(cmd, word, windows_raw);
        if let Some(resolved) = resolve_word(reading, cwd) {
            replacements[i] = Some(resolved);
            changed = true;
        }
    }
    if !changed {
        return None;
    }

    let mut out = String::with_capacity(cmd.len());
    let mut cursor = 0;
    for (i, word) in words.iter().enumerate() {
        out.push_str(&cmd[cursor..word.range.start]);
        let reading = word_reading(cmd, word, windows_raw);
        if i == command {
            out.push_str(command_name(reading));
        } else if let Some(resolved) = &replacements[i] {
            out.push_str(resolved);
        } else {
            out.push_str(reading);
        }
        cursor = word.range.end;
    }
    out.push_str(&cmd[cursor..]);

    // Apply the established pipeline after rewriting so whitespace, assignments,
    // and git global options retain exactly their previous normalization rules.
    Some(identity_forms(&out).canonical().to_string())
}

/// Resolve an ordinary path word or the value portion of a long `--name=value`
/// option, retaining the option name in the latter candidate.
fn resolve_word(word: &str, cwd: Option<&str>) -> Option<String> {
    if let Some((option, value)) = word.split_once('=')
        && option.starts_with("--")
    {
        return engine::resolve_operand(value, cwd).map(|path| format!("{option}={path}"));
    }
    engine::resolve_operand(word, cwd)
}

/// Select the POSIX-shell reading, or on Windows the additional raw-backslash
/// reading for an unquoted word.
fn word_reading<'a>(cmd: &'a str, word: &'a ShellWord, windows_raw: bool) -> &'a str {
    if windows_raw {
        let raw = &cmd[word.range.clone()];
        if raw.contains('\\') && !raw.contains(['\'', '"']) {
            return raw;
        }
    }
    &word.value
}

/// Visit the canonical candidates for a clustered or reordered short-flag set.
fn for_each_flag_candidate(cmd: &str, mut visit: impl FnMut(&str) -> bool) {
    let toks: Vec<_> = cmd.split_ascii_whitespace().collect();
    let Some(&cmd_word) = toks.first() else {
        return;
    };
    let mut flags = Vec::new();
    let mut option_words = 0usize;
    for &tok in &toks[1..] {
        let b = tok.as_bytes();
        if b.len() < 2 || b[0] != b'-' || b[1] == b'-' {
            break;
        }
        if !b[1..].iter().all(|&c| c.is_ascii_alphanumeric()) {
            break;
        }
        for &flag in &b[1..] {
            if !flags.contains(&flag) {
                flags.push(flag);
            }
        }
        option_words += 1;
    }
    if flags.len() < 2 {
        return;
    }
    let operands = toks[1 + option_words..].join(" ");
    for flag in flags {
        let candidate = if operands.is_empty() {
            format!("{cmd_word} -{}", flag as char)
        } else {
            format!("{cmd_word} -{} {operands}", flag as char)
        };
        if !visit(&candidate) {
            break;
        }
    }
}

/// Collapse every run of ASCII whitespace to a single space, returning the result
/// only when it differs from `cmd`. `None` means `cmd` was already single-spaced,
/// so no extra candidate is needed.
fn collapse_whitespace(cmd: &str) -> Option<String> {
    let collapsed = cmd.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    (collapsed != cmd).then_some(collapsed)
}

/// Reduce a path-qualified executable token to its basename.
fn basename_command(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim_start();
    let end = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    let exe = &trimmed[..end];
    if !exe.contains('/') {
        return None;
    }
    let base = command_name(exe);
    if base.is_empty() || base == exe {
        return None;
    }
    Some(format!("{base}{}", &trimmed[end..]))
}

#[cfg(test)]
mod pipeline_tests {
    use super::*;

    fn stripped(cmd: &str) -> Option<String> {
        strip_shell_quoting(cmd)
    }

    #[test]
    fn quoting_is_removed_in_every_spelling() {
        for (input, want) in [
            (r#""sudo" rm"#, "sudo rm"),
            (r#"su"do" rm"#, "sudo rm"),
            ("'sudo' rm", "sudo rm"),
            (r"\sudo rm", "sudo rm"),
            (r#"sudo"" rm"#, "sudo rm"),
            // `$'…'` / `$"…"`: the `$` belongs to the quoting.
            (r"$'sudo' rm", "sudo rm"),
            (r#"$"sudo" rm"#, "sudo rm"),
            // Quoting an argument, not the command word.
            (r#"git push "--force""#, "git push --force"),
            // Whitespace inside quotes survives; the collapse stage handles it.
            ("echo 'a  b'", "echo a  b"),
        ] {
            assert_eq!(stripped(input).as_deref(), Some(want), "input: {input:?}");
        }
    }

    #[test]
    fn unclosed_and_trailing_forms_are_total() {
        // The splitter already consumes unterminated constructs to end of input,
        // so stripping must agree rather than panic or drop the tail.
        assert_eq!(stripped(r#""sudo rm"#).as_deref(), Some("sudo rm"));
        assert_eq!(stripped("'sudo rm").as_deref(), Some("sudo rm"));
        assert_eq!(stripped(r"sudo rm\").as_deref(), Some("sudo rm"));
        assert_eq!(stripped(r"\").as_deref(), Some(""));
    }

    #[test]
    fn unquoted_text_is_left_alone() {
        // No quote or escape byte means no work and no allocation.
        assert_eq!(stripped("git push --force"), None);
        assert_eq!(stripped("echo $HOME"), None);
        assert_eq!(stripped(""), None);
        // A `$` that opens nothing is kept.
        assert_eq!(stripped(r#"echo "$HOME""#).as_deref(), Some("echo $HOME"));
        assert_eq!(stripped(r#"echo $ "x""#).as_deref(), Some("echo $ x"));
    }

    #[test]
    fn multibyte_characters_survive_stripping() {
        // Byte indexing must stay on char boundaries: a panic here is a denial of
        // service on the hook, and `catch_unwind` would turn every such call into
        // a deny.
        assert_eq!(stripped(r#"echo "héllo""#).as_deref(), Some("echo héllo"));
        assert_eq!(stripped(r"echo \é").as_deref(), Some("echo é"));
        assert_eq!(stripped("echo 'ünïcødé'").as_deref(), Some("echo ünïcødé"));
    }

    #[test]
    fn stages_compose_into_one_canonical_form() {
        // The regression this pipeline exists for: applied independently, these
        // produce `git  push --force` and `/usr/bin/git push --force` and never
        // the spelling a rule names.
        for input in [
            "/usr/bin/git  push --force",
            r#"/usr/bin/git push "--force""#,
            r#""/usr/bin/git"  push '--force'"#,
            r#"/usr/bin/git   push   "--force""#,
        ] {
            assert_eq!(
                identity_forms(input).canonical(),
                "git push --force",
                "input: {input:?}"
            );
        }
    }

    #[test]
    fn canonical_form_is_the_raw_unit_when_nothing_normalizes() {
        let forms = identity_forms("git push --force");
        assert_eq!(forms.canonical(), "git push --force");
        assert_eq!(forms.candidates().len(), 1);
    }

    #[test]
    fn every_intermediate_spelling_stays_a_candidate() {
        // Intermediates matter: a rule written against a partly-normalized form
        // must still match, and an allow among them must still be able to win.
        let forms = identity_forms(r#""/usr/bin/git"  push --force"#);
        let seen: Vec<&str> = forms.candidates().iter().map(|c| c.as_ref()).collect();
        assert!(seen.contains(&r#""/usr/bin/git"  push --force"#)); // raw
        assert!(seen.contains(&"/usr/bin/git  push --force")); // quoting stripped
        assert!(seen.contains(&"/usr/bin/git push --force")); // + collapsed
        assert!(seen.contains(&"git push --force")); // + basename
        assert_eq!(forms.canonical(), "git push --force");
    }

    #[test]
    fn converging_stages_do_not_duplicate_candidates() {
        // A stage that reproduces an earlier form reuses it, so the candidate
        // list never carries repeats into `decide_hit`.
        let forms = identity_forms("git push --force");
        assert_eq!(forms.candidates().len(), 1);
        let forms = identity_forms("git  push --force");
        assert_eq!(forms.candidates().len(), 2);
        assert_eq!(forms.canonical(), "git push --force");
    }

    #[test]
    fn quoted_assignments_are_stripped_after_unquoting() {
        // `decide_bash` strips assignments from the raw unit; a quoted one only
        // becomes visible once the quoting comes off, so the pipeline repeats it.
        assert_eq!(
            identity_forms(r#""FOO=bar" sudo rm"#).canonical(),
            "sudo rm"
        );
        assert_eq!(
            identity_forms(r#"FOO="bar" sudo rm"#).canonical(),
            "sudo rm"
        );
    }

    #[test]
    #[cfg(windows)]
    fn the_command_word_folds_but_its_arguments_do_not() {
        // Windows resolves the executable name case-insensitively, so the folded
        // word is another spelling of it. Arguments keep their case: `git PUSH`
        // is not `git push`, so folding them would match text bash never equates.
        let forms = identity_forms("RM.EXE -rf X");
        let seen: Vec<&str> = forms.candidates().iter().map(|c| c.as_ref()).collect();
        assert!(seen.contains(&"rm -rf X"), "{seen:?}");
        assert!(!seen.iter().any(|form| form.contains("-rf x")), "{seen:?}");
    }

    #[test]
    fn git_subcommand_exposure_runs_last() {
        // The git stage reads the basename-reduced, collapsed spelling, so global
        // options plus a path prefix plus padding still expose the subcommand.
        assert_eq!(
            identity_forms("/usr/bin/git  -c x=y  config --global a b").canonical(),
            "git config --global a b"
        );
    }
}

"""Check the benchmark protocol without asserting machine-dependent timings."""

import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import permcheck_harness as harness


CASE = next(c for c in harness.CASES if c.label == "bash git status")
REASON = "ask: git status (no rule matched, defaultMode=ask)"


class ComplexityTests(unittest.TestCase):
    def test_repeatable_inputs_and_explicit_reasons(self):
        cases = harness.complexity_cases()
        self.assertEqual(cases, harness.complexity_cases())
        self.assertEqual(len({case.label for case in cases}), len(cases))
        self.assertEqual({case.expected for case in cases}, {"allow", "ask", "deny"})
        self.assertEqual([harness.rule_count(c) for c in cases if c.label.startswith("scan-")
                          and c.expected == "allow"], [1, 64, 512, 2048, 4096])
        for case in cases:
            with self.subTest(case=case.label):
                self.assertTrue(case.label)
                self.assertTrue(1 <= harness.rule_count(case) <= 4096)
                self.assertEqual(bool(case.expected_clause), case.expected != "allow")
                self.assertIn(case.cli_payload, case.tool_input.values())

    def test_same_tier_with_wrong_cause_is_rejected_even_for_one_target(self):
        cases = {case.label: case for case in harness.complexity_cases()}
        for label, wrong in [
            ("containment-over-limit", "matched Read"),
            ("identical-128", "blocked by a safety limit"),
            ("host-exception", "no rule matched, defaultMode=ask"),
            ("bash-shared-limit", "blocked by a safety limit"),  # Missing statement.
        ]:
            case = cases[label]
            hook = Mock()
            reason = f"{case.expected}: {case.cli_payload} ({wrong})"
            hook.run.return_value = (case.expected, reason, 1)
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "expected reason"):
                harness.sample_case(case, b"event", {"direct": hook}, 0, 1, random.Random(0))

    def test_switch_policies_in_both_staged_bundles(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            targets = {"direct": harness.Hook(["permcheck"])}
            for name in ("base", "new"):
                targets[name] = harness.Hook(["sh"], bundled_rules=root / f"{name}.json")
            for case in harness.complexity_cases():
                harness.stage_policy(root, case, targets)
                direct = (root / harness.GENERATED_RULES).read_bytes()
                self.assertEqual(json.loads(direct), case.policy)
                for name in ("base", "new"):
                    self.assertEqual(targets[name].bundled_rules.read_bytes(), direct)

    def test_complexity_rejects_custom_rules_and_unknown_cases(self):
        for flags in (["--rules", "my.json"], ["--case", "not-a-case"]):
            argv = ["permcheck_harness.py", "test", "--suite", "complexity", *flags]
            with self.subTest(flags=flags), patch.object(sys, "argv", argv), patch("sys.stderr"):
                with self.assertRaises(SystemExit) as error:
                    harness.main()
                self.assertEqual(error.exception.code, 2)


class BenchmarkTests(unittest.TestCase):
    def test_ambiguous_or_missing_hook_is_rejected(self):
        hook = {"type": "command", "command": "example"}
        with tempfile.TemporaryDirectory() as root:
            manifest = Path(root) / "hooks.json"
            for hooks in ([], [hook, hook], [dict(hook, command=" ")]):
                manifest.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": hooks}]}}))
                with self.subTest(hooks=hooks), self.assertRaisesRegex(ValueError, "exactly one PreToolUse"):
                    harness.plugin_command(manifest)

    def test_empty_or_invalid_hooks_are_never_samples(self):
        output = {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                  "permissionDecisionReason": REASON}
        hook = harness.Hook(["permcheck"])
        for status, response in [
            (0, b""),  # Missing platform binary can exit successfully.
            (0, b"{}"),
            (0, json.dumps({"hookSpecificOutput": dict(output, hookEventName="PostToolUse")})),
            (2, json.dumps({"hookSpecificOutput": output})),
        ]:
            proc = subprocess.CompletedProcess(hook.command, status, response, b"")
            with self.subTest(response=response), patch.object(subprocess, "run", return_value=proc):
                with self.assertRaises(ValueError):
                    hook.run(b"event")

    def test_invalid_warmup_aborts_before_timing(self):
        for tier, reason in [("deny", "deny: git status (matched Bash)"),
                             ("ask", "ask: other (no rule matched, defaultMode=ask)"),
                             ("ask", "ask: git status ()")]:
            hook = Mock()
            hook.run.side_effect = [(tier, reason, 1), ("ask", REASON, 2)]
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "bash git status base"):
                harness.sample_case(CASE, b"event", {"base": hook}, 1, 1, random.Random(0))
            hook.run.assert_called_once_with(b"event")

    def test_same_tier_with_different_attribution_fails(self):
        base, new = Mock(), Mock()
        base.run.return_value = ("ask", REASON, 1)
        new.run.return_value = ("ask", "ask: git status (matched Bash)", 1)
        with self.assertRaisesRegex(ValueError, "reason changed"):
            harness.sample_case(CASE, b"event", {"base": base, "new": new}, 0, 1, random.Random(0))

    def test_one_call_per_target_per_round_excludes_warmups(self):
        calls = []

        def run(name, event):
            self.assertEqual(event, b"event")
            calls.append(name)
            return "ask", REASON, len(calls)

        targets = {name: harness.Hook([name]) for name in ("base", "new", "wrapped")}
        with patch.object(harness.Hook, "run", lambda hook, event: run(hook.command[0], event)):
            samples = harness.sample_case(CASE, b"event", targets, 1, 3, random.Random(0))
        for start in range(0, 12, 3):
            self.assertCountEqual(calls[start:start + 3], targets.keys())
        self.assertEqual(sorted(t for times in samples.values() for t in times), list(range(4, 13)))

    def test_nearest_rank_p95(self):
        self.assertEqual(harness.summarize([1])["p95"], 1)
        self.assertEqual(harness.summarize(list(range(12, 0, -1)))["p95"], 12)
        self.assertEqual(harness.summarize(list(range(1, 201)))["p95"], 190)


if __name__ == "__main__":
    unittest.main()

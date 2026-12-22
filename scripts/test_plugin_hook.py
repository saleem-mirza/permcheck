"""Exercise the packaged hook command with a local release build."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from permcheck_harness import REPO, find_binary, staged_hook


HOOKS = REPO / "plugin" / "hooks"
EVENT = b'{"tool_name":"Bash","tool_input":{"command":"git status"}}\n'


class PluginHookTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="permcheck hook ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.binary = find_binary(str(REPO / "target" / "release" / "permcheck"))
        self.hook = staged_hook(self.root, HOOKS / "permcheck-hook.sh", HOOKS / "hooks.json",
                                self.binary, REPO / "rules" / "permcheck.json")
        (self.executable,) = (self.root / "bin").iterdir()
        self.bundled = self.root / "rules" / "permcheck.json"

    def invoke(self, event=EVENT, command=None):
        return subprocess.run(command or self.hook.command, env=self.hook.env,
                              input=event, capture_output=True, timeout=15)

    def check_decision(self, rules, expected, event=EVENT, command=None):
        direct = subprocess.run([self.binary, "--hook", "--rules", rules],
                                input=event, capture_output=True, check=True)
        result = self.invoke(event, command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, direct.stdout)
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], expected)

    def test_policy_precedence_and_reload(self):
        project = self.root / "project files"
        local = project / ".permcheck" / "rules.json"
        override = self.root / "override rules.json"
        self.hook.env["CLAUDE_PROJECT_DIR"] = project.as_posix()
        self.check_decision(self.bundled, "ask")
        local.parent.mkdir(parents=True)
        local.write_text('{"allow":["Bash"]}')
        self.check_decision(local, "allow")
        self.hook.env["PERMCHECK_RULES"] = override.as_posix()
        override.write_text('{"deny":["Bash"]}')
        self.check_decision(override, "deny")
        override.write_text('{"ask":["Bash"]}')
        self.check_decision(override, "ask")
        override.write_text("bad JSON")
        self.check_decision(override, "deny")
        self.hook.env["PERMCHECK_RULES"] = ""
        self.check_decision(local, "allow")

    def test_native_launch_leaves_bundle_unchanged(self):
        self.check_decision(self.bundled, "ask")
        self.check_decision(self.bundled, "deny", b"invalid event")
        self.assertEqual(list(self.executable.parent.iterdir()), [self.executable])

    def test_missing_binary_ignores_stale_generic_launcher(self):
        self.executable.rename(self.root / "bin" / ("permcheck" + self.executable.suffix))
        result = self.invoke()
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))

    def test_bash_can_run_without_uname(self):
        # An inherited MACHTYPE can describe the parent shell.
        self.hook.env["MACHTYPE"] = "unknown"
        command = [shutil.which("bash") or "bash", "-c", "uname() { return 1; }; " + self.hook.command[-1]]
        self.check_decision(self.bundled, "ask", command=command)

    @unittest.skipUnless(os.name == "nt", "the .cmd wrapper requires cmd.exe")
    def test_cmd_wrapper_keeps_special_characters_in_paths(self):
        # Delayed expansion would strip the "!", miss the binary and fail open.
        for name in ("plain dir", "wow! dir!", "paren (x86) dir"):
            with self.subTest(name=name):
                root = self.root / name
                for part in ("bin", "rules"):
                    shutil.copytree(self.root / part, root / part)
                script = root / "hooks" / "permcheck-hook.cmd"
                script.parent.mkdir()
                shutil.copy(HOOKS / script.name, script)
                self.hook.env["CLAUDE_PLUGIN_ROOT"] = str(root)
                result = self.invoke(command=[script])
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                output = json.loads(result.stdout)["hookSpecificOutput"]
                self.assertEqual(output["permissionDecision"], "ask")

    @unittest.skipUnless(os.name == "nt", "checks the Windows C runtime linkage")
    def test_windows_binary_links_the_c_runtime_statically(self):
        # .cargo/config.toml sets this. RUSTFLAGS in the environment overrides it.
        image = self.executable.read_bytes().lower()
        for dll in (b"vcruntime140", b"api-ms-win-crt-"):
            self.assertNotIn(dll, image)

    @unittest.skipIf(os.name == "nt", "direct shebang execution requires Unix")
    def test_standalone_root_and_non_executable_binary(self):
        self.hook.env.pop("CLAUDE_PLUGIN_ROOT")
        script = [self.root / "hooks" / "permcheck-hook.sh"]
        self.check_decision(self.bundled, "ask", command=script)
        self.executable.chmod(0o644)
        result = self.invoke(command=script)
        self.assertEqual((result.returncode, result.stdout), (0, b""))

    @unittest.skipUnless(shutil.which("dash"), "force the portable probe in dash")
    def test_single_probe_and_exact_forwarding(self):
        # A shell fixture identifies the selected file and preserves the input
        # bytes and exit status, including an undeliverable decision (exit 2).
        command = ["dash", "-c", '''
            uname() {
                printf '%s\\n' "$*" >> "$CLAUDE_PLUGIN_ROOT/probes"
                printf '%s\\n' "$TEST_PLATFORM"
                return "$TEST_STATUS"
            }
        ''' + self.hook.command[-1]]
        cases = {
            "Darwin arm64": "darwin-arm64", "Darwin x86_64": "darwin-x64",
            "Linux aarch64": "linux-arm64", "Linux arm64": "linux-arm64",
            "Linux x86_64": "linux-x64", "Linux amd64": "linux-x64",
            "MINGW64_NT-10.0 x86_64": "windows-x64.exe", "MSYS_NT-10.0 arm64": "windows-x64.exe",
            "CYGWIN_NT-10.0 x86_64": "windows-x64.exe", "Windows_NT AMD64": "windows-x64.exe",
        }
        for suffix in set(cases.values()):
            stub = self.root / "bin" / ("permcheck-" + suffix)
            stub.write_text('#!/bin/sh\nprintf "%s\\n" "${0##*/}" "$@"\ncat\nexit 2\n')
            stub.chmod(0o755)

        probes = self.root / "probes"
        for platform, suffix in {**cases, "Unknown x86_64": None, "Linux riscv64": None}.items():
            with self.subTest(platform=platform):
                self.hook.env.update(TEST_PLATFORM=platform, TEST_STATUS="0")
                probes.write_text("")
                result = self.invoke(command=command)
                self.assertEqual(probes.read_text(), "-sm\n")
                self.assertEqual(result.stderr, b"")
                if suffix:
                    args = f"permcheck-{suffix}\n--hook\n--rules\n{self.bundled.as_posix()}\n".encode()
                    self.assertEqual((result.returncode, result.stdout), (2, args + EVENT))
                else:
                    self.assertEqual((result.returncode, result.stdout), (0, b""))
        self.hook.env.update(TEST_PLATFORM="Linux x86_64", TEST_STATUS="1")
        result = self.invoke(command=command)
        self.assertEqual((result.returncode, result.stdout), (0, b""))


if __name__ == "__main__":
    unittest.main()

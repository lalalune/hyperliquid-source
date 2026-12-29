import subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/registry_loss.py"


class RegistryLossFilesFlag(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        registry = self.root / "research/byte-windows.json"
        registry.parent.mkdir(parents=True)
        registry.write_text('{"schema_version":1,"windows":[]}')
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.email=a@b.c", "-c", "user.name=a",
                 "commit", "-qm", "registry")

    def git(self, *words):
        subprocess.run(["git", "-C", str(self.root), *words],
                       check=True, capture_output=True)

    def run_tool(self, *words):
        return subprocess.run([sys.executable, str(TOOL), *words],
                              cwd=self.root, capture_output=True, text=True)

    def test_files_without_merge_is_refused_not_ignored(self):
        # --files only has meaning with --merge; beside two revisions
        # it was silently dropped and the id comparison alone reported
        # a clean guard for a file-loss check that never ran.
        result = self.run_tool("--files", "HEAD", "HEAD")
        self.assertEqual(result.returncode, 2,
                         result.stdout + result.stderr)
        self.assertIn("--files requires --merge", result.stderr)

    def test_merge_with_revisions_is_refused_not_ignored(self):
        result = self.run_tool("--merge", "HEAD", "HEAD")
        self.assertEqual(result.returncode, 2,
                         result.stdout + result.stderr)
        self.assertIn("not both", result.stderr)

    def test_two_revision_guard_still_runs(self):
        result = self.run_tool("HEAD", "HEAD")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("missing 0", result.stdout)


if __name__ == "__main__":
    unittest.main()

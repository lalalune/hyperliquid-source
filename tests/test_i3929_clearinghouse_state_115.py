"""Replay the static anchors and the expected replies of `clearinghouseState`."""
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3929-clearinghouse-state-reply"


def run(name):
    return subprocess.run([sys.executable, PACKET / name], capture_output=True, text=True)


class ClearinghouseState(unittest.TestCase):
    def test_anchors_match_and_reject_changed_bytes(self):
        result = run("check.py")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("35 anchors match, and each rejects a changed byte", result.stdout)

    def test_the_rust_test_expects_the_separate_calculation(self):
        source = (ROOT / "src/hl-node/src/clearinghouse_state.rs").read_text()
        text = "".join(re.findall(r'r#"(.*?)"#', source))
        replies = run("expected.py").stdout.splitlines()
        self.assertEqual(len(replies), 2)
        for reply in replies:
            self.assertIn(reply, text)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3929-clearinghouse-state-reply/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'check.py', 'expected.py', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()

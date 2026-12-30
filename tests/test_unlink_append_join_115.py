import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-006-node115-unlink-append-join"


class TestUnlinkAppendJoin115(unittest.TestCase):
    def test_manifest_covers_packet(self):
        entries = dict(
            reversed(line.split(None, 1))
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
        self.assertEqual(set(entries), set(["README.md", "records.json", "verify.py"]))
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-unlink-append-join/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'records.json', 'verify.py'])
        for rel, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_records_shape(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["target_sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(rec["rows"]), 4)
        for row in rec["rows"]:
            self.assertEqual(len(row["unlink_wrapper_calls"]), 1)
            self.assertEqual(len(row["append_calls"]), 1)
            self.assertTrue(row["unlink_before_append"])

    def test_live_self_test(self):
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"],
                              cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

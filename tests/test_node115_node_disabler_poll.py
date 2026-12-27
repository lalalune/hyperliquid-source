"""RE-012 node_disabler periodic poll 0x5a6d200 near-match evidence for node #115."""

import hashlib
import json
import pathlib
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
PACKET = REPO / "research" / "work-items" / "RE-012-node115-node-disabler-poll"
TARGET = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestNodeDisablerPoll115(unittest.TestCase):
    @unittest.skipUnless(TARGET.exists(), "node #115 artifact not present")
    def test_target_facts_and_controls(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), str(TARGET), "--self-test"],
                             cwd=REPO, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("self-test: 4/4 controls fail closed", out.stdout)
        row = json.loads(out.stdout.splitlines()[-1])
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(row["bytes"], 389)
        self.assertEqual(row["body_sha256"], rec["body_sha256"])
        self.assertEqual((row["facts"], row["calls"]), (12, 5))
        self.assertEqual(row["request_drop"], dict(bytes=156, relocation_fields=9, symbols=6, non_relocation_differences=0))

    def test_records_partial(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertFalse(rec["matched"])
        cmp = rec["model_comparison"]
        self.assertFalse(cmp["matched"])
        self.assertEqual((cmp["equal_insns"], cmp["target_insns"], len(cmp["hunks"])), (79, 87, 5))
        self.assertEqual(len(rec["experiments"]), 9)
        self.assertIn("byte identity of 0x5a6d200", rec["not_claimed"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-disabler-poll/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'model/ctx.rs', 'model/lib.rs', 'model/main.rs', 'records.json', 'request-drop.hex', 'validation.txt', 'verify.py'])
        names = set()
        for line in filter(None, (PACKET / "MANIFEST.sha256").read_text().split(chr(10))):
            digest, name = line.split("  ", 1)
            names.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertIn("verify.py", names)
        self.assertIn("model/lib.rs", names)
        self.assertIn("request-drop.hex", names)


if __name__ == "__main__":
    unittest.main()

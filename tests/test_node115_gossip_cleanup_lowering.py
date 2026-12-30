"""RE-012 second gossip panic cleanup (0x2cbfc40) lowering experiments for node #115."""

import hashlib
import json
import pathlib
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
PACKET = REPO / "research" / "work-items" / "RE-012-node115-gossip-cleanup-lowering"
TARGET = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestGossipCleanupLowering115(unittest.TestCase):
    @unittest.skipUnless(TARGET.exists(), "node #115 artifact not present")
    def test_native_structure_and_controls(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), str(TARGET), "--self-test"],
                             cwd=REPO, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("self-test: 4/4 controls fail closed", out.stdout)
        row = json.loads(out.stdout.splitlines()[-1])
        self.assertEqual((row["bytes"], row["switch"], row["inline_release_calls"]), (197, "bit-test", 2))

    def test_records_negative(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertFalse(rec["matched"])
        rows = {r["label"]: r for r in rec["rows"]}
        self.assertEqual(len(rows), 17)
        native = rows.pop("native-2cbfc40")
        self.assertEqual(native["sha256"], "7636055d24544f7ae47ae4052cc56c79604b2db23ac3e595dad54091f7be5494")
        self.assertTrue(all(not r["raw_equal"] for r in rows.values()))
        self.assertEqual(rows["os-cdylib"]["switch"], "bit-test")
        self.assertEqual(rows["o3-cdylib"]["switch"], "jump-table")
        self.assertEqual(rows["attr-cold"]["sha256"], rows["o3-cdylib"]["sha256"])
        self.assertEqual(rows["attr-optimize-size"]["switch"], "jump-table")

    def test_manifest(self):
        names = set()
        for line in filter(None, (PACKET / "MANIFEST.sha256").read_text().split(chr(10))):
            digest, name = line.split("  ", 1)
            names.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(names, {p.name for p in PACKET.iterdir() if p.name != "MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-gossip-cleanup-lowering/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'records.json', 'root.rs', 'rootbin.rs', 'validation.txt', 'verify.py'])


if __name__ == "__main__":
    unittest.main()

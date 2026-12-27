import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-reassess-fees-par-collect"
SHARD = ROOT / "research/byte-windows/fp-exchange-3919-reassess-fees-par-collect.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class ReassessFeesParCollectTests(unittest.TestCase):
    def test_manifest_lock_and_window(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-reassess-fees-par-collect/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/jem/lib.rs', 'harness/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=913, relocations=18))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(0x231F240, 0x231F5D1)])
        for w, r in zip(windows, rec["records"]):
            self.assertEqual(w["dependency"], "vendored-crates")
            orig = w
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != r["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], r["source_body_sha256"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/fp-exchange-3919-reassess-fees-par-collect.json", index["shards"])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertIn("LOCATION OK", out)
        self.assertEqual(out.count("NEGATIVE"), 10)


if __name__ == "__main__":
    unittest.main()

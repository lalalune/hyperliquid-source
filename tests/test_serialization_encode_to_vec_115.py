import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-encode-to-vec"
TARGET = ROOT / "artifacts/node/115/hl-node"
STARTS = [0x232baa0, 0x5823210, 0x5823bc0]


class SerializationEncodeToVecTests(unittest.TestCase):
    def test_manifest_and_records(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'harness/batch.rs', 'harness/jem_shim.rs', 'harness/lib.rs', 'harness/wrappers.rs', 'offline.log', 'rebuild.py', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=3, bytes=1470, relocations=27))
        self.assertEqual([r["start"] for r in rec["records"]], STARTS)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK:", out)
        self.assertEqual(out.count("jump_table_entries="), 0)


if __name__ == "__main__":
    unittest.main()

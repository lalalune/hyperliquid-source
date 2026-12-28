import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-vec-writer-twins"
TARGET = ROOT / "artifacts/node/115/hl-node"
STARTS = [0x2a01300, 0x5b3e0b0, 0x4e09fe0, 0x2cd6de0, 0x5820410]


class SerializationVecWriterTwinsTest(unittest.TestCase):
    def test_manifest_and_records(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-vec-writer-twins/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'fde_packet.py', 'harness/chunks.rs', 'harness/enum_order.rs', 'harness/enum_plain.rs', 'harness/lib.rs', 'harness/lib_enum_order.rs', 'harness/lib_enum_plain.rs', 'harness/state_record.rs', 'offline.log', 'rebuild.py', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=5, bytes=4307, relocations=80))
        self.assertEqual([r["start"] for r in rec["records"]], STARTS)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK:", out)
        self.assertEqual(out.count("jump_table_entries="), 2)


if __name__ == "__main__":
    unittest.main()

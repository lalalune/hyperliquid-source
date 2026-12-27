import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-row-writes"
SHARD = ROOT / "research/byte-windows/fp-storage-3910-dec24-row-writes.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXTENTS = [(0x57C49F0, 0x57C5120), (0x57C5120, 0x57C58CF)]


class StorageRowWritesTests(unittest.TestCase):
    def test_manifest_and_windows(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-row-writes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/jem_shim.rs', 'harness/app/main.rs', 'harness/row/src/lib.rs', 'harness/row/src/put.rs', 'harness/serializer/lib.rs', 'harness/table/src/clock.rs', 'harness/table/src/lib.rs', 'harness/table/src/rocksdb.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=2, bytes=3807, relocations=79))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], EXTENTS)
        for window, record in zip(windows, rec["records"]):
            self.assertIn(window["source"]["body_sha256"], (record["source_body_sha256"], record["target_body_sha256"]))

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 16 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 17)


if __name__ == "__main__":
    unittest.main()

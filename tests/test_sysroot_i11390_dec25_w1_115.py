import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11390-sysroot-dec25-w1"
SHARD = ROOT / "research/byte-windows/dep-sysroot-11390-dec25-w1.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXTENTS = [(0x59D0C90, 0x59D0D82, "rust-alloc"), (0x2B7EE50, 0x2B7F05E, "rust-core"),
           (0x565BFC0, 0x565C0BA, "rust-std"), (0x565C0C0, 0x565C22B, "rust-std")]


class SysrootWave1Tests(unittest.TestCase):
    def test_manifest_and_windows(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'harness/chain.rs', 'harness/into_iter.rs', 'harness/jem_shim.rs', 'harness/packet.rs', 'offline.log', 'README.md', 'records.json', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=4, bytes=1381, relocations=46))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["dependency"]) for w in windows], EXTENTS)
        for window, record in zip(windows, rec["records"]):
            self.assertIn(window["source"]["body_sha256"], (record["source_body_sha256"], record["target_body_sha256"]))

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 32 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 33)


if __name__ == "__main__":
    unittest.main()

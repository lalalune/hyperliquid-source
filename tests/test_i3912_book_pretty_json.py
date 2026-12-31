"""Verify the RE-006-i3912-book-pretty-json packet against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-i3912-book-pretty-json"
EXPECTED_MANIFEST_ENTRIES = ('README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'dests.py', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'plan.json')
SHARD = ROOT / "research/byte-windows/orderbook-i3912-book-pretty-json.json"


class TestI3912BookPrettyJson(unittest.TestCase):
    def test_census_verify(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 2 windows 1496 bytes 1308 raw-equal", proc.stdout)

    def test_manifest_lockfile_and_shard(self):
        manifest = (PKT / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*") for line in manifest if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES))
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], [w["start"] for w in doc["windows"]])
        self.assertEqual({w["start"]: w["component"] for w in shard["windows"]}, {0x38CCCE0: "orderbook", 0x38CD8C0: "orderbook"})
        self.assertTrue(all("dependency" not in w for w in shard["windows"]))

    def test_only_pretty_book_writer_is_credited(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in doc["windows"]], [0x38CCCE0, 0x38CD8C0])
        for w in doc["windows"]:
            self.assertRegex(w["symbol"], r"^<orderbook_rmp_wave3::BookDirect as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>>$")


if __name__ == "__main__":
    unittest.main()

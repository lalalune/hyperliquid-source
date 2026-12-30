"""Offline checks of RE-009-i3910-storage-dec24-row-count-u64 and its unwind and placement packets."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-row-count-u64"
UNWIND = ROOT / "research/work-items/RE-009-i3910-storage-dec24-row-count-u64-unwind"
PLACEMENT = ROOT / "research/work-items/RE-009-i3910-storage-dec24-row-count-u64-placement"
SHARD = ROOT / "research/byte-windows/fp-storage-3910-dec24-row-count-u64.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


def self_test(packet):
    return subprocess.run([sys.executable, "-B", str(packet / "verify.py"), "--self-test"],
                          capture_output=True, text=True, check=True).stdout


class StorageRowCountU64Tests(unittest.TestCase):
    def test_manifests_cover_the_packets(self):
        for packet in (PACKET, UNWIND, PLACEMENT):
            rows = [line.split("  ", 1) for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in rows:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)
            files = {str(p.relative_to(packet)) for p in packet.rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts}
            self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
            self.assertEqual(sorted(name for _, name in rows), sorted(files - {"MANIFEST.sha256"}))

    def test_window(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=1625, relocations=41))
        (window,), (record,) = json.loads(SHARD.read_text())["windows"], rec["records"]
        self.assertEqual((window["start"], window["end"]), (0x51EB190, 0x51EB7E9))
        orig = window
        while isinstance(orig, dict) and orig["source"]["body_sha256"] not in (record["source_body_sha256"], record["target_body_sha256"]) and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertIn(orig["source"]["body_sha256"], (record["source_body_sha256"], record["target_body_sha256"]))

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_code_self_test(self):
        out = self_test(PACKET)
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_unwind_self_test(self):
        out = self_test(UNWIND)
        self.assertIn("1 storage windows, 1625 code bytes", out)
        self.assertEqual(out.count("control rejected:"), 10)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_placement_self_test(self):
        self.assertIn("1 storage windows, 1625 bytes: raw-equal", self_test(PLACEMENT))


if __name__ == "__main__":
    unittest.main()

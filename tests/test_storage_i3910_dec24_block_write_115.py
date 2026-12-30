"""Offline checks of RE-009-i3910-storage-dec24-block-write and its unwind packet."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-block-write"
UNWIND = ROOT / "research/work-items/RE-009-i3910-storage-dec24-block-write-unwind"
SHARD = ROOT / "research/byte-windows/fp-storage-3910-dec24-block-write.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


def self_test(packet):
    return subprocess.run([sys.executable, "-B", str(packet / "verify.py"), "--self-test"],
                          capture_output=True, text=True, check=True).stdout


class StorageBlockWriteTests(unittest.TestCase):
    def test_manifests_cover_the_packets(self):
        for packet in (PACKET, UNWIND):
            rows = [line.split("  ", 1) for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in rows:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)
            files = {str(p.relative_to(packet)) for p in packet.rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts}
            self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-block-write/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/jem_shim.rs', 'harness/app/main.rs', 'harness/row/src/lib.rs', 'harness/row/src/put.rs', 'harness/serializer/lib.rs', 'harness/table/src/clock.rs', 'harness/table/src/lib.rs', 'harness/table/src/rocksdb.rs', 'offline.log', 'records.json', 'verify.py'])
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())

    def test_window(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=1355, relocations=29))
        (window,), (record,) = json.loads(SHARD.read_text())["windows"], rec["records"]
        self.assertEqual((window["start"], window["end"]), (0x5828A30, 0x5828F7B))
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
        self.assertIn("1 storage windows, 1355 code bytes", out)
        self.assertEqual(out.count("control rejected:"), 10)


if __name__ == "__main__":
    unittest.main()

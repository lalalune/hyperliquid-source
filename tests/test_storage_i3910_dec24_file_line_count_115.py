"""Offline checks of RE-009-i3910-storage-dec24-file-line-count and its unwind packet."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-file-line-count"
UNWIND = ROOT / "research/work-items/RE-009-i3910-storage-dec24-file-line-count-unwind"
TARGET = ROOT / "artifacts/node/115/hl-node"


def self_test(packet):
    return subprocess.run([sys.executable, "-B", str(packet / "verify.py"), "--self-test"],
                          capture_output=True, text=True, check=True).stdout


class StorageFileLineCountTests(unittest.TestCase):
    def test_manifests_cover_the_packets(self):
        for packet in (PACKET, UNWIND):
            rows = [line.split("  ", 1) for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in rows:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)
            files = {str(p.relative_to(packet)) for p in packet.rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts}
            self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-file-line-count/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/base/build_mode.rs', 'harness/base/fu.rs', 'harness/base/lib.rs', 'harness/base/limited.rs', 'harness/base/shell.rs', 'harness/base/static_config.rs', 'harness/base/word.rs', 'harness/jem_shim.rs', 'harness/main.rs', 'offline.log', 'proposed-window.json', 'records.json', 'verify.py'])
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-file-line-count-unwind/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])

    def test_proposed_window(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=1083, relocations=20))
        window, record = json.loads((PACKET / "proposed-window.json").read_text())["window"], rec["records"][0]
        self.assertEqual((window["start"], window["end"]), (0x1500E50, 0x150128B))
        self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])
        self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_code_self_test(self):
        out = self_test(PACKET)
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_unwind_self_test(self):
        out = self_test(UNWIND)
        self.assertIn("1 foundation windows, 1083 code bytes", out)
        self.assertEqual(out.count("control rejected:"), 10)


if __name__ == "__main__":
    unittest.main()

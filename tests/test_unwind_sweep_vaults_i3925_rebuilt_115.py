"""RE-002 #11364 / #3925: unwind records and data objects of rebuilt vaults functions of node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-vaults-i3925-rebuilt"
REL = PACKET.relative_to(ROOT).as_posix()
BINARY = ROOT / "artifacts/node/115/hl-node"
RESULT = 'verified 12 unwind records {"equal": 12}; 65 data objects 3331 bytes 8 relocations; 85 controls rejected'


class VaultsRebuilt(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'cases.json', 'components.json', 'objects.bin', 'offline.log', 'packet.py', 'records.json', 'records.jsonl', 'results.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    def test_stored_objects_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "packet.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(RESULT, p.stdout)

    def test_registered_windows_are_the_packet_objects(self):
        rows = json.loads((ROOT / "research/data-windows/five-vaults-1225-data.json").read_text())["data_windows"]
        mine = [r for r in rows if r["evidence"] == REL + "/records.json"]
        objects = json.loads((PACKET / "records.json").read_text())["objects"]
        self.assertEqual([(r["address"], r["size"], r["component"], r["target_body_sha256"]) for r in mine],
                         [(o["address"], o["size"], o["component"], o["body_sha256"]) for o in objects])

    def test_log_records_the_rebuild(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rebuild gives the same 12 unwind records and 65 data objects", log)
        self.assertIn(RESULT, log)


if __name__ == "__main__":
    unittest.main()

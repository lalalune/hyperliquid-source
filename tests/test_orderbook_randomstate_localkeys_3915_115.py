"""RE-006 issue 3915: promoted RandomState KEYS LocalKey objects of node 115 (identification, no windows)."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-randomstate-localkeys"
sys.path[:0] = [str(PACKET)]
import localkeys  # noqa: E402

ORDERBOOK_ROWS = {"0x641ce88", "0x64624c8", "0x64978f0"}


class RandomStateLocalKeys115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'localkeys.py', 'offline.log', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_words_against_target(self):
        localkeys.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 6)
        self.assertTrue(ORDERBOOK_ROWS <= {r["address"] for r in doc["records"]})
        self.assertIn("RandomState3new4KEYS", " ".join(doc["probe_pointer_callees"]))

    def test_inventory_rows(self):
        rows = {}
        for line in (ROOT / "research/work-items/RE-006-i3915-orderbook-data-inventory/data.tsv").read_text().splitlines()[1:]:
            cells = line.split(chr(9))
            rows[cells[0]] = cells[2]
        self.assertTrue(all(rows.get(a) == "pointer-table" for a in ORDERBOOK_ROWS))

    def test_not_registered(self):
        text = (ROOT / "research/data-windows.json").read_text()
        self.assertNotIn("RE-006-i3915-randomstate-localkeys", text)


if __name__ == "__main__":
    unittest.main()

"""RE-006 issue 3915: merged format templates and book/slab file names read only by orderbook code."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-fmt-templates"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import templates  # noqa: E402
import byte_progress  # noqa: E402


class OrderbookFmtTemplates115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.toml', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/book/book/impl_insert_order.rs', 'probe-src/l1/src/book/book/mod.rs', 'probe-src/l1/src/book/book_orders.rs', 'probe-src/l1/src/book/level.rs', 'probe-src/l1/src/books.rs', 'probe-src/l1/src/lib.rs', 'probe-src/l1/src/slab/slab.rs', 'probe.bin', 'records.json', 'target.json', 'templates.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_strings_against_target(self):
        self.assertEqual(templates.verify(), 10)
        doc = json.loads((PACKET / "records.json").read_text())
        kinds = [r["kind"] for r in doc["records"]]
        self.assertEqual(kinds.count("format template"), 4)
        self.assertEqual(kinds.count("panic Location file name"), 6)
        self.assertEqual(sum(r["size"] for r in doc["records"]), 245)

    def test_dropped(self):
        target = json.loads((PACKET / "target.json").read_text())
        self.assertEqual(sorted(r["address"] for r in target["dropped"]), ["0x43697b", "0x44bac0"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-ob-str-")]
        self.assertEqual(len(mine), 10)
        self.assertEqual(sum(r["bytes"] for r in mine), 245)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "orderbook" and not r.get("dependency") for r in mine))


if __name__ == "__main__":
    unittest.main()

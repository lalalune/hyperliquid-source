"""RE-009 issue 3910: rocksdb::Error tables and methods behind anyhow, rechecked against node 115."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-rocksdb-error-vtables"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import match  # noqa: E402
from byte_progress import load_registry  # noqa: E402


class RocksdbErrorVtables115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_tables_and_functions_against_target(self):
        match.verify()
        doc = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual([t["size"] for t in doc["tables"]], [48, 88, 88, 32, 32, 32])
        self.assertEqual(len(doc["records"]), 23)
        self.assertTrue(all(r["extent_equal"] and r["comparison"]["relocation_qualified"] for r in doc["records"]))

    def test_registry_windows(self):
        registry = load_registry(ROOT)
        doc = json.loads((PACKET / "comparison.json").read_text())
        mine = [w for w in registry["windows"] if w["id"].startswith("node115-rocksdb-error-vt-")]
        self.assertEqual(sorted(w["start"] for w in mine),
                         [0x1695d70, 0x1695d80, 0x1695d90, 0x1696020, 0x1698e20, 0x169b460])
        for name in ("bodies.bin", "comparison.json"):
            rel = "research/work-items/RE-009-i3910-rocksdb-error-vtables/" + name
            self.assertEqual(registry["evidence_sha256"][rel], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        blob = (PACKET / "bodies.bin").read_bytes()
        for w in mine:
            i = w["relocations"]["pointer"][1]
            r = doc["records"][i]
            self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
            self.assertEqual(w["component"], "storage")
            self.assertIn(w["dependency"], ("vendored-crates", "rust-core"))
            body = blob[w["source"]["offset"]:w["source"]["offset"] + w["source"]["length"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["source"]["body_sha256"])
        others = [w for w in registry["windows"] if w["target"] == "node115" and w not in mine]
        for w in mine:
            self.assertFalse(any(o["start"] < w["end"] and w["start"] < o["end"] for o in others), hex(w["start"]))


if __name__ == "__main__":
    unittest.main()

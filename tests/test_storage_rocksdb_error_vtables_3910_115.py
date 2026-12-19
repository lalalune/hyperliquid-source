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
                         [0x1696020, 0x169b460])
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

    def test_data_windows(self):
        import byte_progress
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-rocksdb-error-vtables-")]
        self.assertEqual([(r["start"], r["end"], r["relocation_bytes"]) for r in mine], [(0x6408a90, 0x6408bd0, 29 * 8)])
        self.assertTrue(all(r["raw_equal"] and r["relocation_qualified"] and r["section"] == ".data.rel.ro"
                            and r["component"] == "storage" and r["dependency"] == "vendored-crates" for r in mine))
        doc = json.loads((PACKET / "tables.json").read_text())
        comparison = {t["start"]: t for t in json.loads((PACKET / "comparison.json").read_text())["tables"]}
        self.assertEqual(sorted(comparison), [t["start"] for t in doc["tables"]])
        for t in doc["tables"]:
            self.assertEqual([(r["offset"], r["addend"]) for r in t["relocations"]],
                             [(o, int(to, 16)) for o, to, _ in comparison[t["start"]]["slots"]])
        self.assertEqual(len(doc["window"]["relocations"]), 29)

if __name__ == "__main__":
    unittest.main()

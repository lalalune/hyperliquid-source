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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-rocksdb-error-vtables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'comparison.json', 'match.py', 'objects.py', 'offline.log', 'probe.rs', 'tables.bin', 'tables.json'])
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
        for live in mine:
            w = live
            if live["start"] == 0x169b460:
                # The new jump placement retains this packet's full compiler
                # record. Check the resolved GOT slot and its loader target.
                w = live["prior_candidate"]
                for key in ("id", "target", "component", "dependency", "start", "end", "target_body_sha256"):
                    self.assertEqual(live[key], w[key], key)
                self.assertIsNone(live["relocations"])
                base = "research/work-items/RE-009-i3910-db-ffi/"
                self.assertEqual(live["evidence"], base + "records.json")
                source = live["source"]
                self.assertEqual(source["path"], base + "placed.bin")
                for path in (live["evidence"], source["path"]):
                    self.assertEqual(match.digest((ROOT / path).read_bytes()), registry["evidence_sha256"][path])
                proof = json.loads((ROOT / live["evidence"]).read_bytes())
                row, = [r for r in proof["records"] if r["id"] == live["id"]]
                self.assertEqual(proof["target_sha256"], match.SHA)
                self.assertEqual((source["offset"], source["length"], source["encoding"]),
                                 (row["source_offset"], 6, "binary"))
                start = source["offset"]
                body = (ROOT / source["path"]).read_bytes()[start:start + 6]
                node = match.Node()
                self.assertEqual(body, node.read(w["start"], 6))
                self.assertEqual(match.digest(body), source["body_sha256"])
                self.assertEqual(source["body_sha256"], w["target_body_sha256"])
                self.assertEqual(body[:2], bytes.fromhex("ff25"))
                slot = w["end"] + int.from_bytes(body[2:], "little", signed=True)
                field, = row["fields"]
                self.assertEqual((field["offset"], field["kind"], field["resolved"]), (2, 9, slot))
                self.assertEqual((slot, node.relative[slot]), (0x64dfc18, 0x14566a0))
            i = w["relocations"]["pointer"][1]
            r = doc["records"][i]
            self.assertEqual(w["relocations"], {"path": w["evidence"], "pointer": ["records", i, "relocations"]})
            self.assertEqual(w["evidence"], str((PACKET / "comparison.json").relative_to(ROOT)))
            self.assertEqual(w["source"]["path"], str((PACKET / "bodies.bin").relative_to(ROOT)))
            self.assertEqual(w["source"]["offset"], r["source_offset"])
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

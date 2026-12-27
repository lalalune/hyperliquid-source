"""Recheck the node #115 opaque-field result drop-glue windows against the captured bytes."""
import hashlib
import importlib.util
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-opaque-field-result-drop-glue"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location("dropglue_opaque_match", HERE / "match.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class DropGlue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t, cls.doc, cls.blob = mod.recheck()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-opaque-field-result-drop-glue/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/gen.py', 'harness/specs/opaque_field.py', 'match.py', 'objfile.py', 'offline.log', 'windows.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

    def test_registered(self):
        for i, r in enumerate(self.doc["records"]):
            w, = as_registered([self.t.win[r["start"]]], HERE.name)
            self.assertEqual((w["end"], w["target_body_sha256"], w["dependency"]), (r["end"], r["target_body_sha256"], "rust-core"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])

    def test_corrupted_code_byte_is_rejected(self):
        for r in self.doc["records"]:
            n = r["end"] - r["start"]
            body = self.blob[r["source_offset"]:r["source_offset"] + n]
            masks = {x["offset"] + k for x in r["relocations"] for k in range(-2, 4)}
            bad = bytearray(self.t.at(r["start"], n))
            bad[next(i for i in range(n) if i not in masks)] ^= 0xFF
            self.assertFalse(mod.equal(body, bytes(bad), r["relocations"])["relocation_qualified"])

    def test_wrong_callee_table_or_node_size_is_rejected(self):
        seen = set()
        for r in self.doc["records"]:
            for i, x in enumerate(r["relocations"]):
                if "table" in x:
                    change = {"table": [v + 1 for v in x["table"]]}
                elif "node_sizes" in x:
                    change = {"node_sizes": [v + 8 for v in x["node_sizes"]]}
                elif x["symbol"].startswith("_rjem_"):
                    change = {"symbol": "_rjem_je_malloc"}
                else:
                    continue
                if tuple(change) in seen:
                    continue
                rels = [dict(y) for y in r["relocations"]]
                rels[i].update(change)
                seen.add(tuple(change))
                self.assertIsNone(mod.check(self.t, r["start"], rels))
        self.assertEqual(seen, {("table",), ("symbol",)})

    def test_out_of_line_field_is_not_named(self):
        for r in self.doc["records"]:
            self.assertIn(", T", r["type"])
            self.assertNotIn("L1Map", r["type"])


if __name__ == "__main__":
    unittest.main()

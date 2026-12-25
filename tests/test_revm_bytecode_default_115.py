"""Controls for the #115 revm-bytecode default bytecode initializer comparisons (issue #11390)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from registry_history import packet_row  # noqa: E402
PACKET = ROOT / "research/work-items/RE-002-node115-revm-bytecode-default"


class RevmBytecodeDefaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("revm_bytecode_default", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=3, bytes=1617, raw_equal_bytes=1457))

    def test_changed_code_symbol_extent_or_mask_is_rejected(self):
        for index, row in enumerate(self.doc["records"]):
            masked = set(f["offset"] + i for f in row["relocations"] for i in range(4))
            at = row["source_offset"] + next(i for i in range(row["end"] - row["start"]) if i not in masked)
            blob = bytearray(self.blob)
            blob[at] ^= 1
            doc = copy.deepcopy(self.doc)
            doc["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
            size = row["end"] - row["start"]
            doc["records"][index]["source_body_sha256"] = hashlib.sha256(blob[row["source_offset"]:][:size]).hexdigest()
            with self.assertRaises(ValueError):
                self.m.verify(doc, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(), lambda r: r.update(symbol="other")):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m.verify(doc, self.blob)

    def test_masked_loads_must_read_the_empty_hash(self):
        keep = self.m.TARGETS[0x4350040]
        for index, want in keep[-1]:
            other = tuple((i, bytes(len(w)) if i == index else w) for i, w in keep[-1])
            if other == keep[-1]:
                other = tuple((i, bytes([1]) if i == index else w) for i, w in keep[-1])
            self.m.TARGETS[0x4350040] = keep[:-1] + (other,)
            try:
                with self.assertRaisesRegex(ValueError, "referent"):
                    self.m.verify(self.doc, self.blob)
            finally:
                self.m.TARGETS[0x4350040] = keep

    def test_registry_rows(self):
        live = dict((w["id"], w) for w in self.m.join.load_registry(ROOT)["windows"])
        rows = [w for w in self.m.windows(self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            self.assertEqual(packet_row(self, live[w["id"]], PACKET.name), w)


if __name__ == "__main__":
    unittest.main()

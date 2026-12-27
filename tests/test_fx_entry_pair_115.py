"""Controls for the two #115 node115-base std HashMap::entry comparisons 0x15543f0 and 0x1554750 (issue #3914)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-fx-entry-pair"


class FxEntryPairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("fx_entry_pair", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=2, bytes=1684, raw_equal_bytes=1656))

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
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].append(dict(offset=0, width=4, kind=2, addend=-4)), lambda r: r.update(symbol="other")):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m.verify(doc, self.blob)

    def test_caller_and_got_slot_are_checked(self):
        for start in sorted(self.m.TARGETS):
            for index, message in ((5, "called from"), (6, "GOT slots"), (7, "GOT slot holds")):
                keep = self.m.TARGETS[start]
                row = list(keep)
                row[index] += 16
                self.m.TARGETS[start] = tuple(row)
                try:
                    with self.assertRaisesRegex(ValueError, message):
                        self.m.verify(self.doc, self.blob)
                finally:
                    self.m.TARGETS[start] = keep

    def test_registry_rows(self):
        live = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in self.m.join.load_registry(ROOT)["windows"]}
        rows = self.m.windows(self.doc)
        self.assertEqual(len(rows), 2)
        for w in rows:
            self.assertEqual(live[w["id"]], w)

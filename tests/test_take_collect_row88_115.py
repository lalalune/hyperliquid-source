"""Controls for the #115 in-place take collect of 88-byte rows (0x2eea5d0) comparison (issue #11390)."""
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
PACKET = ROOT / "research/work-items/RE-002-node115-take-collect-row88"


class TakeCollectRow88Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("take_collect_row88", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=1, bytes=308, raw_equal_bytes=288))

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

    def test_masked_calls_must_reach_the_recorded_targets(self):
        keep = self.m.TARGETS[0x2EEA5D0]
        for index, want in keep[-1]:
            other = tuple((i, (w + 1 if isinstance(w, int) else "other") if i == index else w) for i, w in keep[-1])
            self.m.TARGETS[0x2EEA5D0] = keep[:-1] + (other,)
            try:
                with self.assertRaisesRegex(ValueError, "referent"):
                    self.m.verify(self.doc, self.blob)
            finally:
                self.m.TARGETS[0x2EEA5D0] = keep

    def test_registry_rows(self):
        live = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in self.m.join.load_registry(ROOT)["windows"]}
        rows = [w for w in self.m.windows(self.doc) if w["id"] in live]
        self.assertEqual(len(rows), 1)
        for w in rows:
            self.assertEqual(live[w["id"]], w)


if __name__ == "__main__":
    unittest.main()

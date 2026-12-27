"""Controls for the #115 std environment, process and glibc stub comparisons (issue #11390)."""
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
PACKET = ROOT / "research/work-items/RE-002-node115-std-env-process-probe"


class StdEnvProcessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("std_env_process", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=9, bytes=2109, raw_equal_bytes=1931))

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

    def test_short_bodies_need_their_callee(self):
        checked = [a for a, row in self.m.TARGETS.items() if row[-1]]
        self.assertEqual(len(checked), 4)
        for start in checked:
            row = self.m.TARGETS[start]
            self.m.TARGETS[start] = row[:-1] + ((row[-1][0], "other"),)
            try:
                with self.assertRaisesRegex(ValueError, "callee identity"):
                    self.m.verify(self.doc, self.blob)
            finally:
                self.m.TARGETS[start] = row

    def test_registry_rows(self):
        live = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in self.m.join.load_registry(ROOT)["windows"]}
        rows = [w for w in self.m.windows(self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            self.assertEqual(live[w["id"]], w)


if __name__ == "__main__":
    unittest.main()

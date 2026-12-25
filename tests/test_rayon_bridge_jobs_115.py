"""Controls for the #115 rayon bridge comparisons (issue #3929)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registered_owner  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-rayon-bridge-jobs"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.image = cls.m["Image"]()
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["measure"](self.image, doc, self.blob if blob is None else blob)

    def edited(self, edit, row=0):
        doc = copy.deepcopy(self.doc)
        edit(doc["records"][row])
        return doc

    def first(self, kind):
        return next((i, j) for i, r in enumerate(self.doc["records"])
                    for j, w in enumerate(r["refers"]) if w[0] == kind)

    def test_stored_records(self):
        self.assertEqual(self.m["measure"](self.image, self.doc, self.blob), self.doc["totals"])

    def test_changed_instruction(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["bodies_sha256"] = sha256(blob).hexdigest()
        for r in doc["records"]:
            r["source_body_sha256"] = sha256(blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]).hexdigest()
        self.rejects(doc, bytes(blob))

    def test_changed_extent_mask_or_count(self):
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            self.rejects(self.edited(edit))

    def test_panic_location_is_checked(self):
        i, j = self.first("location")
        for part, value in ((0, "crossbeam-utils"), (1, "src/other.rs"), (2, 1), (3, 1)):
            self.rejects(self.edited(lambda r: r["refers"][j][1].__setitem__(part, value), i))

    def test_vendored_deque_release_has_the_target_lines(self):
        lines = {tuple(w[1]) for r in self.doc["records"] for w in r["refers"]
                 if w[0] == "location" and w[1][0] == "crossbeam-deque"}
        self.assertEqual(lines, {("crossbeam-deque", "src/deque.rs", 64, 33), ("crossbeam-deque", "src/deque.rs", 407, 29)})
        source = (PACKET / "vendor/crossbeam-deque-0.8.5/src/deque.rs").read_text().split("\n")
        self.assertTrue(source[63][32:].startswith("(self.cap - 1)"))
        self.assertTrue(source[406][28:].startswith("2 * buffer.cap"))

    def test_one_callee_name_leads_to_one_function(self):
        i, j = next((i, j) for i, r in enumerate(self.doc["records"]) for j, w in enumerate(r["refers"])
                    if w[0] == "symbol" and "panic_bounds_check" not in w[1] and "$" not in w[1]
                    and r["relocations"][j]["kind"] in (4, 9, 41, 42) and "helper" not in w[1])
        name = self.doc["records"][i]["refers"][j][1]
        other = next(w[1] for r in self.doc["records"] for w, f in zip(r["refers"], r["relocations"])
                     if w[0] == "symbol" and f["kind"] in (4, 9, 41, 42) and w[1] != name and "$" not in w[1]
                     and "helper" not in w[1] and "in_worker" not in w[1])
        self.rejects(self.edited(lambda r: r["refers"][j].__setitem__(1, other), i))

    def test_only_library_functions_are_credited(self):
        owner = self.m["owner"]
        self.assertIsNone(owner("_ZN4core3ptr99drop_in_place$LT$rayon_core..job..StackJob$LT$bridge_jobs..X$GT$$GT$17h0E"))
        self.assertIsNone(owner("_ZN11bridge_jobs3run17h0E"))
        self.assertIsNone(owner("main"))
        self.assertEqual(owner("_ZN10rayon_core4join12join_context17h0E"), "rayon_core")
        self.rejects(self.edited(lambda r: r.update(symbol="main")))

    def test_registered_rows(self):
        shard = as_registered(json.loads(self.m["SHARD"].read_bytes())["windows"], PACKET.name)
        expected = {w["id"]: w for w in self.m["windows"](self.doc, self.image)}
        self.assertGreater(len(shard), 0)
        own = [w for w in shard if w["id"].startswith(self.m["PREFIX"])]
        self.assertGreater(len(own), 0)
        for w in own:
            self.assertEqual(w, expected[w["id"]])
        # Other packets add rows to this shard and own some of these functions:
        # each function still has one owner over the same extent and target body.
        registry = registered_owner.registry_windows(ROOT)
        for w in expected.values():
            registered_owner.owner(registry, w["start"], w["end"], w["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()

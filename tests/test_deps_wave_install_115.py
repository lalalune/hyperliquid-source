"""Controls for the #115 fork-join comparisons pool entry from outside a pool with an owning closure (issue #3923)."""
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
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-install"


class JoinInstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("join_install", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m.verify(doc, self.blob if blob is None else blob)

    def test_records(self):
        totals = self.m.verify(self.doc, self.blob)
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]), (3, 1265, 1106, 3))
        rows = {r["start"]: (r["end"] - r["start"], r["crate"], r["symbol"]) for r in self.doc["records"]}
        self.assertEqual({a: v[:2] for a, v in rows.items()},
                         {0x4F0D6B0: (543, "std"), 0x5448EA0: (309, "rayon_core"), 0x59EAE00: (413, "rayon_core")})
        self.assertIn("LocalKey", rows[0x4F0D6B0][2])
        self.assertIn("into_result", rows[0x5448EA0][2])
        self.assertIn("in_worker_cross", rows[0x59EAE00][2])

    def test_changed_body_mask_extent_symbol_or_destination(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        at = row["source_offset"] + next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[at] ^= 1
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        for r in changed["records"]:
            r["source_body_sha256"] = hashlib.sha256(blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]).hexdigest()
        self.rejects(changed, bytes(blob))
        key = next(k for k in row["destinations"][0] if k != "offset")
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r.update(symbol="_ZN12cold_install4leaf17h0E"),
                     lambda r: r["destinations"][0].update({key: r["destinations"][0][key] + 1})):
            changed = copy.deepcopy(self.doc)
            edit(changed["records"][0])
            self.rejects(changed)

    def test_probe_code_earns_nothing(self):
        owner = self.m.owner
        self.assertIsNone(owner("_ZN4core3ptr99drop_in_place$LT$rayon_core..job..StackJob$LT$cold_install..X$GT$$GT$17h0E"))
        self.assertIsNone(owner("_ZN12cold_install4leaf17h0E"))
        self.assertEqual(owner("_ZN3std6thread5local17LocalKey$LT$T$GT$4with17h0E"), "std")
        self.assertTrue(all(owner(r["symbol"]) == r["crate"] for r in self.doc["records"]))

    def test_registry_rows(self):
        live = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in self.m.join.load_registry(ROOT)["windows"]}
        rows = [w for w in self.m.join.windows(self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            for key in ("start", "end", "target_body_sha256", "dependency", "component", "source"):
                self.assertEqual(live[w["id"]][key], w[key])


if __name__ == "__main__":
    unittest.main()

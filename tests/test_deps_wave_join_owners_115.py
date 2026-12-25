"""Controls for the #115 fork-join comparisons with owning producers and pool entry calls (issue #11390)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-join-owners"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402


class JoinOwnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("join_owners", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m.verify(doc, self.blob if blob is None else blob)

    def test_records(self):
        totals = self.m.verify(self.doc, self.blob)
        self.assertEqual((totals["fdes"], totals["bytes"], totals["shapes"]), (82, 43624, 50))
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size, copies in ((0x3F12810, 486, 6), (0x3F120E0, 505, 2), (0x4F08C10, 524, 3), (0x3F12660, 420, 3),
                                    (0x3F11110, 393, 2), (0x3F136D0, 526, 1), (0x4F09A30, 658, 1), (0x4F09CD0, 478, 1)):
            same = [r for r in rows.values() if r["source_body_sha256"] == rows[start]["source_body_sha256"]]
            self.assertEqual((rows[start]["end"] - start, len(same)), (size, copies))
            self.assertIn("LocalKey", rows[start]["symbol"])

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
                     lambda r: r.update(symbol="_ZN9cold_join4leaf17h0E"),
                     lambda r: r["destinations"][0].update({key: r["destinations"][0][key] + 1})):
            changed = copy.deepcopy(self.doc)
            edit(changed["records"][0])
            self.rejects(changed)

    def test_probe_code_earns_nothing(self):
        owner = self.m.owner
        self.assertIsNone(owner("_ZN4core3ptr99drop_in_place$LT$rayon_core..job..StackJob$LT$cold_join..X$GT$$GT$17h0E"))
        self.assertIsNone(owner("_ZN9cold_join4leaf17h0E"))
        self.assertEqual(owner("_ZN3std6thread5local17LocalKey$LT$T$GT$4with17h0E"), "std")
        self.assertTrue(all(owner(r["symbol"]) == r["crate"] for r in self.doc["records"]))

    def test_registry_rows(self):
        live = {w["id"]: w for w in as_registered(self.m.join.load_registry(ROOT)["windows"], PACKET.name)}
        rows = [w for w in self.m.join.windows(self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            for key in ("start", "end", "target_body_sha256", "dependency", "component", "source"):
                self.assertEqual(live[w["id"]][key], w[key])


if __name__ == "__main__":
    unittest.main()

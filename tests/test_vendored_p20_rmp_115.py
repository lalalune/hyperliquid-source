"""Controls for the #115 rmp-serde container serializer comparisons (issue #3929)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p20-rmp-containers"


class ContainerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob)

    def test_records(self):
        totals = self.m["verify"](self.doc, self.blob)
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]),
                         (48, 54712, 52090, 27))
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size in ((0x52CA490, 2320), (0x52CC2E0, 2320), (0x52D1000, 2320), (0x52C3860, 1421)):
            self.assertEqual(rows[start]["end"] - start, size)
            self.assertIn("collect_seq", rows[start]["symbol"])
        same = [r for r in rows.values() if r["source_body_sha256"] == rows[0x52CC2E0]["source_body_sha256"]]
        self.assertEqual(sorted(r["start"] for r in same), [0x52CA490, 0x52CC2E0, 0x52D1000])

    def test_changed_byte_extent_or_mask(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        n = row["end"] - row["start"]
        for r in changed["records"]:
            if r["source_offset"] == row["source_offset"]:
                r["source_body_sha256"] = hashlib.sha256(blob[r["source_offset"]:r["source_offset"] + n]).hexdigest()
        self.rejects(changed, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            changed = copy.deepcopy(self.doc)
            edit(changed["records"][0])
            self.rejects(changed)
        changed = copy.deepcopy(self.doc)
        changed["records"].insert(1, changed["records"][0])
        self.rejects(changed)

    def test_only_dependency_symbols_are_credited(self):
        owner = self.m["owner"]
        self.assertEqual(owner("_ZN3rmp6encode15write_array_len17h0E"), "rmp")
        self.assertEqual(owner("_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as$u20$"
                               "serde_core..ser..Serializer$GT$11collect_seq17h0E"), "rmp_serde")
        self.assertIsNone(owner("_ZN76_$LT$p20_rmp..Rec$LT$W$C$_$C$_$GT$$u20$as$u20$serde_core..ser..Serialize"
                                "$GT$9serialize17h0E"))
        self.assertIsNone(owner("_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h0E"))
        self.assertIsNone(owner("main"))
        for w in self.m["windows"](self.doc):
            self.assertEqual((w["dependency"], w["component"]), ("vendored-crates", "foundation"))
        changed = copy.deepcopy(self.doc)
        changed["records"][0]["symbol"] = "main"
        self.rejects(changed)

    def test_rmp_callee_must_keep_its_name(self):
        m = self.m["RMP"]
        self.assertEqual(m.match("_ZN3rmp6encode4uint10write_uint17habcE").group(1), "4uint10write_uint")
        self.assertEqual(m.search("rmp (0.8.15) _ZN3rmp6encode4sint10write_sint" + "17h").group(1), "4sint10write_sint")

    def test_registry_rows(self):
        self.m["sys"].path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        live = {w["id"]: w for w in load_registry(ROOT)["windows"]}
        rows = self.m["windows"](self.doc)
        self.assertTrue(all(w["id"] in live for w in rows))
        for w in rows:
            actual = live[w["id"]]
            for key in ("start", "end", "target_body_sha256", "dependency", "component"):
                self.assertEqual(actual[key], w[key])


if __name__ == "__main__":
    unittest.main()

"""Controls for dispatch cross-checks on the pinned Linux node."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-layout-cross-checks"
spec = importlib.util.spec_from_file_location("dispatch_layout_checks", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Controls(unittest.TestCase):
    def test_tables(self):
        offsets = tuple(range(14))
        def table(base):
            return v.struct.pack("<14i", *(1000+delta-base for delta in offsets))
        self.assertEqual(v.table_in(table(0), 0, 1000, offsets), 0)
        for bad in (table(0)[:-4], table(0)+table(56)):
            with self.assertRaisesRegex(ValueError, "table uniqueness"):
                v.table_in(bad, 0, 1000, offsets)

    def test_registry(self):
        rows = v.json.loads((ROOT / "research/byte-windows/ported-codex-branches-115.json").read_bytes())["windows"]
        data = (HERE / "placed.bin").read_bytes()
        for family in v.FAMILIES:
            for start, (raw, fields) in v.load(family).items():
                w, = [x for x in rows if x["start"] == start]
                self.assertEqual(w["prior_candidate"]["source"]["body_sha256"], v.digest(raw))
                self.assertTrue(w["prior_candidate"]["relocations"])
                self.assertFalse(w.get("relocations"))
                at = w["source"]["offset"]
                self.assertEqual(w["target_body_sha256"], v.digest(data[at:at+len(raw)]))


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "requires #115")
class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.calls = v.anchors(cls.image)

    def test_replay(self):
        blob, report = v.calculate(self.image)
        self.assertEqual(blob, (HERE / "placed.bin").read_bytes())
        self.assertEqual(report, json.loads((HERE / "records.json").read_bytes()))
        self.assertEqual(sum(x["raw_after"]-x["raw_before"] for x in report["records"]), 903)

    def test_conflicting_peer(self):
        group = "setglobal"
        cases = v.load(group)
        a, b, c = cases
        peers = {addr: bytearray(self.image.body(addr, 2801)) for addr in (b, c)}
        peers[c][108] ^= 1
        with self.assertRaisesRegex(ValueError, "peer consensus"):
            v.predict(group, a, cases, peers, {}, self.calls)

    def test_wrong_flush(self):
        cases = v.load("childvault")
        a, b = cases
        peers = {b: self.image.body(b, 1590)}
        linked, _ = v.predict("childvault", a, cases, peers, {}, (self.calls[0][::-1], self.calls[1]))
        delta = {i for i, (x, y) in enumerate(zip(linked, self.image.body(a, 1590))) if x != y}
        self.assertTrue(delta)
        self.assertLessEqual(delta, set(range(1323, 1327)))

    def test_target_rejected_as_peer(self):
        cases = v.load("l1vote")
        with self.assertRaisesRegex(ValueError, "peer set"):
            v.predict("l1vote", next(iter(cases)), cases, cases, {}, self.calls)


if __name__ == "__main__":
    unittest.main()

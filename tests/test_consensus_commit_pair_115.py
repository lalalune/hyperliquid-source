"""Constructor, ownership, and exception route checks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-commit-pair"
spec = importlib.util.spec_from_file_location("commit_pair_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class CommittedPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.cpu_image = v.replay.x.Image(cls.image.data)
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.meta = json.loads((HERE / "compiler.json").read_text())
        cls.record = json.loads((HERE / "records.json").read_text())

    def test_complete_body(self):
        code, diff = v.check(self.image, self.raw, self.meta)
        self.assertEqual(code, (HERE / "linked.bin").read_bytes())
        self.assertEqual(diff, self.record["unwind"])
        self.assertEqual(diff["result"], "landing-pads")
        mask = {f["offset"]+i for f in self.meta["fields"] for i in range(4)}
        self.assertEqual(len(mask), 96)
        self.assertEqual(sum(x == y and i not in mask for i, (x, y) in
                             enumerate(zip(code, self.raw, strict=True))), 917)

    def test_tag_combinations(self):
        observed = v.replay.cases(self.image.data)
        self.assertEqual(observed, self.record["replay"])
        self.assertEqual((observed["cases"], observed["included"]), (104, 64))

    def test_boundary(self):
        maximum = v.replay.MAX
        for a, b, expected in ((maximum, maximum, True), (maximum, 0, False),
                               (maximum-2, maximum, True), (maximum-3, maximum-1, False)):
            actual, _ = v.replay.case(self.cpu_image, a, b, False, True, False)
            self.assertEqual(actual, expected)

    def test_round_selection(self):
        for site, byte in ((0x4fb0007, 0x44), (0x4fb002e, 0x45), (0x4fb0036, 1), (0x4fb003f, 0x84)):
            with self.subTest(site=hex(site)), self.assertRaisesRegex(ValueError, "round predicate"):
                v.replay.case(self.cpu_image, 4, 5, False, False, False, {site: byte})

    def test_allocation_size(self):
        with self.assertRaisesRegex(ValueError, "allocation order"):
            v.replay.case(self.cpu_image, 4, 5, False, False, False, {0x4fb02d2: 0x70})

    def test_unwind_must_differ(self):
        meta = copy.deepcopy(self.meta)
        meta["frame"]["lsda"] = self.record["unwind"]["node_lsda"]
        with self.assertRaisesRegex(ValueError, "unwind fields"):
            v.compare_unwind(self.image, meta)

    def test_wrong_pad(self):
        meta = copy.deepcopy(self.meta)
        meta["frame"]["sites"][9][2] = 1001
        with self.assertRaisesRegex(ValueError, "cleanup routing"):
            v.compare_unwind(self.image, meta)

    def test_relocation_integrity(self):
        for key in ("kind", "offset", "addend"):
            meta = copy.deepcopy(self.meta)
            meta["fields"][0][key] += 1
            with self.assertRaisesRegex(ValueError, "compiler field"):
                v.place(self.raw, meta)
        raw = bytearray(self.raw)
        raw[197] = 1
        with self.assertRaisesRegex(ValueError, "placeholder"):
            v.place(raw, self.meta)

    def test_cleanup_binding(self):
        bad = copy.copy(self.image)
        bad.slots = dict(self.image.slots)
        bad.slots[0x64df4c0] = bad.slots[0x64df480]
        with self.assertRaisesRegex(ValueError, "helper slot"):
            v.check(bad, self.raw, self.meta)

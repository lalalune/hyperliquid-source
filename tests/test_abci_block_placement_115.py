"""Controls for the two ABCI block-application layouts."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-class-value-placement"
spec = importlib.util.spec_from_file_location("abci_block_link", PACKET / "block_link.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class BlockPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.cases = v.inputs()
        cls.roles = v.anchors(cls.image)
        cls.peer = cls.image.body(v.LAYOUTS[1][0], v.LAYOUTS[1][1])

    def test_replay(self):
        output, report = v.calculate(self.image)
        self.assertEqual(output, (PACKET / "blocks.bin").read_bytes())
        self.assertEqual(report, json.loads((PACKET / "blocks.json").read_bytes()))
        self.assertEqual([r["raw_before"] for r in report["records"]], [5707, 5944])

    def test_layout_roles(self):
        pairs, common = self.roles
        swapped = dict(pairs, begin=pairs["begin"][::-1])
        reference, _ = v.predict(0, self.cases, self.peer, self.roles)
        bad, _ = v.predict(0, self.cases, self.peer, (swapped, common))
        changes = {i for i, (x, y) in enumerate(zip(reference, bad)) if x != y}
        self.assertTrue(changes)
        self.assertLessEqual(changes, set(range(426, 430)))

    def test_conflicting_peer(self):
        peer = bytearray(self.peer)
        peer[493] ^= 1
        with self.assertRaisesRegex(ValueError, "conflicting peer"):
            v.predict(0, self.cases, peer, self.roles)

    def test_unresolved(self):
        cases = copy.deepcopy(self.cases)
        pos, kind, add, _ = cases[0][2][0]
        cases[0][2][0] = (pos, kind, add, "unknown")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            v.predict(0, cases, self.peer, self.roles)

    def test_registry_history(self):
        rows = json.loads((ROOT / "research/byte-windows/api7-abci-match-1226.json").read_bytes())["windows"]
        placed = (PACKET / "blocks.bin").read_bytes()
        for start, raw, _ in self.cases:
            row, = [w for w in rows if w["start"] == start]
            pos = row["source"]["offset"]
            self.assertEqual(row["target_body_sha256"], v.digest(placed[pos:pos+len(raw)]))
            self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], v.digest(raw))
            self.assertTrue(row["prior_candidate"]["relocations"])
            self.assertEqual(row["prior_candidate"]["prior_candidate"]["comparison_mode"], "extent-mismatch")



class RebuildControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        spec = importlib.util.spec_from_file_location("abci_rebuild", PACKET / "rebuild_blocks.py")
        cls.module = importlib.util.module_from_spec(spec)
        from unittest.mock import patch
        with patch.dict(sys.modules, {"block_link": v}):
            spec.loader.exec_module(cls.module)

    def test_compiler_renaming(self):
        before = dict(symbol="func17haaaaaaaaaaaaaaaaE", offset=12, addend=-4, kind=4)
        after = dict(before, symbol="func17hbbbbbbbbbbbbbbbbE")
        self.module.compare_fields([after], [before], {}, {})
        for change in [dict(symbol="other"), dict(offset=13), dict(kind=2), dict(addend=0)]:
            with self.assertRaises(ValueError):
                self.module.compare_fields([dict(after, **change)], [before], {}, {})

    def test_collapsed_and_split_symbols(self):
        first = dict(symbol="func17haaaaaaaaaaaaaaaaE")
        second = dict(symbol="func17hbbbbbbbbbbbbbbbbE")
        for a, b in (([first, first], [first, second]), ([first, second], [first, first])):
            with self.assertRaisesRegex(ValueError, "symbol correspondence"):
                self.module.compare_fields(a, b, {}, {})

    def test_field_constant(self):
        field = dict(symbol="item", data="0000")
        with self.assertRaisesRegex(ValueError, "compiler field data"):
            self.module.compare_fields([field], [dict(field, data="0100")], {}, {})


if __name__ == "__main__":
    unittest.main()

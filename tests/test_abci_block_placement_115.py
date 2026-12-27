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


if __name__ == "__main__":
    unittest.main()

"""Static controls for the live ABCI collector's allocation cleanup."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-collector-cleanup-115"
spec = importlib.util.spec_from_file_location("collector_cleanup", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class Cleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.three, cls.four = [json.loads((PACKET / f"c{i}.json").read_bytes()) for i in (3, 4)]
        cls.roles, _ = v.bind_calls(cls.image, cls.four["collector"])
        cls.symbol, = [s for s, addr in cls.roles.items() if addr == v.CLEANUP]

    def test_replay(self):
        data, rec = v.report(self.image, self.three, self.four)
        self.assertEqual(data, (PACKET / "linked.bin").read_bytes())
        self.assertEqual(rec, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((rec["raw_before"], rec["raw_after"]), (242, 253))

    def test_prior_object(self):
        folder = v.ITEMS / "RE-001-node115-foundation-zip"
        prior = json.loads((folder / "records.json").read_bytes())
        row, = [r for r in prior["records"] if r["start"] == v.CLEANUP]
        at = row["source_offset"]
        self.assertEqual(v.raw(self.three["helpers"][self.symbol]),
                         bytes.fromhex((folder / "rebuilt.hex").read_text(encoding='utf-8'))[at:at+253])

    def test_other_codegen_unit_partition(self):
        other = self.four["helpers"][self.symbol]
        self.assertEqual(len(v.raw(other)), 253)
        self.assertEqual(len(v.compare(other, v.reference(self.image, v.CLEANUP))), 123)

    def test_wrong_allocation_landing(self):
        bad = copy.deepcopy(self.four["collector"])
        bad["sites"][0][2] += 1
        with self.assertRaisesRegex(ValueError, "exception region"):
            v.bind_calls(self.image, bad)

    def test_swap_allocator_roles(self):
        bad = copy.deepcopy(self.four["collector"])
        refs = bad["fields"]
        refs[1][3], refs[2][3] = refs[2][3], refs[1][3]
        with self.assertRaisesRegex(ValueError, "collector role"):
            v.bind_calls(self.image, bad)

    def test_wrong_drop_binding(self):
        bad = dict(self.roles)
        row, = [s for s, addr in bad.items() if addr == v.ROW]
        bad[row] += 1
        changed = v.place(self.three["helpers"][self.symbol], bad)
        self.assertNotEqual(changed, (PACKET / "linked.bin").read_bytes())

    def test_changed_placeholder(self):
        bad = copy.deepcopy(self.three["helpers"][self.symbol])
        raw = bytearray(v.raw(bad))
        raw[41] ^= 1
        bad["body"] = raw.hex()
        with self.assertRaisesRegex(ValueError, "field"):
            v.place(bad, self.roles)


if __name__ == "__main__":
    unittest.main()

"""Withheld-body and helper-selection controls for central HIP-3 deployment."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-hipdeploy-relocation-fields"
spec = importlib.util.spec_from_file_location("hip_deploy_placement", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class Deployment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.build = v.inputs()
        cls.image = v.uc.load_target()
        cls.expected = (HERE / "placed.bin").read_bytes()
        cls.report = json.loads((HERE / "records.json").read_bytes())
        # Wipe all 6,160 bytes before even constructing the call-site census.
        at = cls.image._offset(".text", v.START)
        data = bytearray(cls.image.data)
        data[at:at+len(cls.raw)] = bytes(len(cls.raw))
        with patch.object(cls.image, "data", data):
            cls.census = v.Census(cls.image)
            with patch.object(v, "Census", return_value=cls.census):
                cls.result = v.predict(cls.image, cls.raw, cls.build)

    def test_no_handler_bytes(self):
        linked, log, checks = self.result
        self.assertEqual(linked, self.expected)
        self.assertEqual(log, self.report["fields"])
        self.assertEqual(checks, self.report["helpers"])
        self.assertEqual(sum(row["same"] for row in checks.values()), 11)
        self.assertEqual(linked, self.image.body(v.START, v.END-v.START))
        self.assertEqual(sum(a == b for a, b in zip(self.raw, linked)), 5746)
        with self.assertRaisesRegex(ValueError, "withheld handler"):
            self.census.body(v.START)

    def test_missing_and_extra_candidates(self):
        census = copy.copy(self.census)
        census.unused = self.census.unused.copy()
        for candidates in ([], [0x22e56a0, 0x23989e0]):
            census.unused[23689] = candidates
            with self.assertRaisesRegex(ValueError, "ambiguous extent"):
                census.unique(23689, lambda a, b: True)

    def test_disagreeing_peers(self):
        with self.assertRaisesRegex(ValueError, "peer agreement"):
            self.census.peer((0x2949800, 68), (0x2949940, 68))

    def test_composite_tables(self):
        for cell in (0, 24):
            bad = copy.deepcopy(self.build)
            bad["table_relocations"][cell]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "jump tables"):
                v.table_address(self.image, bad)

    def test_nonfield_preserved(self):
        damaged = bytearray(self.raw)
        damaged[0] ^= 1
        with patch.object(v, "Census", return_value=self.census):
            linked, _, _ = v.predict(self.image, damaged, self.build)
        self.assertEqual([i for i, (a, b) in enumerate(zip(linked, self.expected)) if a != b], [0])

    def test_wrong_addend(self):
        bad = copy.deepcopy(self.build)
        proxy, = [r for r in bad["relocations"] if r["offset"] == 3608]
        proxy["addend"] = 0
        with patch.object(v, "Census", return_value=self.census), self.assertRaisesRegex(ValueError, "addend"):
            v.predict(self.image, self.raw, bad)


if __name__ == "__main__":
    unittest.main()

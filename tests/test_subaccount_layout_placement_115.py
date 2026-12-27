"""Controls on static subaccount dispatch placement."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-subaccount-layout-placement"
spec = importlib.util.spec_from_file_location("subaccount_placement", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class CompilerObjects(unittest.TestCase):
    def test_source_metadata(self):
        cases = v.inputs()
        self.assertEqual([len(body) for body, _ in cases.values()], [2491, 2246, 2621])
        self.assertEqual([len(fields) for _, fields in cases.values()], [27, 23, 25])

    def test_nonzero_field(self):
        with self.assertRaisesRegex(ValueError, "compiler field"):
            v.link(None, "central", (b"\x01\x00\x00\x00", [(0, 4, -4, "x")]), {}, {})


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.models = v.inputs()

    def test_replay(self):
        linked, record = v.calculate(self.image)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        self.assertEqual(record, v.read(HERE / "records.json"))
        self.assertEqual([r["gain"] for r in record["records"]], [102, 96])
        self.assertEqual([r["counts"]["sibling"] for r in record["records"]], [15, 3])

    def test_both_bodies_withheld(self):
        data = bytearray(self.image.data)
        ranges = [v.PROFILES[n][:2] for n in ("central", "recording")]
        for addr, size in ranges:
            p = self.image._offset(".text", addr)
            data[p:p+size] = bytes(size)
        original = self.image.body

        def guarded(addr, length):
            for start, size in ranges:
                self.assertTrue(addr+length <= start or start+size <= addr)
            return original(addr, length)

        with patch.object(self.image, "body", guarded), patch.object(self.image, "data", data):
            linked, _ = v.predict(self.image, self.models)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())

    def test_wrong_layout(self):
        peer = v.timed(self.image, self.models)
        model = self.models["recording"]
        good, _ = v.link(self.image, "recording", model, peer, v.RECORDING)
        wrong, _ = v.link(self.image, "recording", model, peer,
                          {k: val for k, val in v.RECORDING.items() if k != "sum"})
        self.assertNotEqual(good, wrong)

    def test_conflicting_witness(self):
        overrides = dict(v.CENTRAL)
        overrides["volumes"] = [v.CENTRAL["volumes"][0], v.RECORDING["sum"][0]]
        with self.assertRaisesRegex(ValueError, "inconsistent witnesses"):
            v.link(self.image, "central", self.models["central"], v.timed(self.image, self.models), overrides)

    def test_operand_boundary(self):
        with self.assertRaisesRegex(ValueError, "witness opcode"):
            v.operand(self.image, 0x2c59480, 332, 9)


if __name__ == "__main__":
    unittest.main()

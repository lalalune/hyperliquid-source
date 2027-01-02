"""RE-005 #3912. No shared displacement mask until all 61 references align."""
from contextlib import redirect_stdout
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-005-node115-trailing-stop-capacity"
SPEC = importlib.util.spec_from_file_location("trailing_capacity_115", PACKET/"replay.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


def flip(text, offset):
    data = bytearray.fromhex(text)
    data[offset] ^= 1
    return data.hex()


class TrailingCapacity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = proof.load()
        old, = json.loads((proof.f.PRETTY/"census.json").read_bytes())["records"]
        cls.refs = old["target_operands"]

    def test_complete_replay(self):
        output = io.StringIO()
        with redirect_stdout(output):
            proof.main()
        self.assertEqual(output.getvalue(), (PACKET/"comparison.log").read_text(encoding='utf-8'))

    def test_relocation_shape(self):
        for field in ("offset", "width", "kind", "addend"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "position|RELA"):
                r = deepcopy(self.records["opening"])
                r["relocations"][0][field] += 1
                proof.displacements("opening", r, self.refs)
        with self.assertRaisesRegex(ValueError, "RELA"):
            proof.displacements("rustc", self.records["opening"], self.refs)

    def test_corrupt_link_and_frame(self):
        for field, offset, error in (("linked", 1086, "fixed byte"), ("linked", 20, "linked reference"),
                                     ("object", 20, "object displacement"), ("fde", 12, "range"),
                                     ("fde", 52, "CFI|CFA"), ("cie", 0, "CIE")):
            with self.subTest(field=field, offset=offset), self.assertRaisesRegex(ValueError, error):
                r = deepcopy(self.records["opening"])
                r[field] = flip(r[field], offset)
                proof.displacements("opening", r, self.refs)

    def test_full_edge_and_equal_size_control(self):
        r = self.records["opening"]
        fields = proof.displacements("opening", r, self.refs)
        fde = bytes.fromhex(r["fde"])
        wrong_branch = bytes.fromhex(flip(r["linked"], 1087))
        with self.assertRaisesRegex(ValueError, "outside relocation"):
            proof.compare_opening(r, fields, wrong_branch, fde, self.refs)
        both = self.records["both"]
        fields = proof.displacements("both", both, self.refs)
        with self.assertRaisesRegex(ValueError, "no shared mask"):
            proof.compare_opening(both, fields, bytes.fromhex(r["linked"]), fde, self.refs)


if __name__ == "__main__":
    unittest.main()

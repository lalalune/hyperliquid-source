"""Issue #3911 transport PC32 controls on the static node #115 image."""
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-visitor-placement"
probe = runpy.run_path(str(PACKET / "rebuild.py"))


class VisitorPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = probe["replay"]()

    def test_complete_disjoint_fdes(self):
        rows = sorted(self.result["records"], key=lambda r: r["start"])
        self.assertEqual(len(rows), 21)
        self.assertEqual(sum(r["end"]-r["start"] for r in rows), 551)
        self.assertEqual(sum(len(r["bindings"]) for r in rows), 22)
        for left, right in zip(rows, rows[1:]):
            self.assertLessEqual(left["end"], right["start"])

    def test_ambiguous_description_is_rejected(self):
        find = probe["predict"]
        self.assertEqual(find(b"struct X with 1 elementstruct X", 10, "struct X"), (33, [10]))
        for data in [b"struct X with 2 elements", b"struct Xstruct X"]:
            with self.assertRaisesRegex(ValueError, "ambiguous or missing"):
                find(data, 10, "struct X")

    def test_every_body_and_operand_is_checked(self):
        linked = bytes.fromhex((PACKET / "placed.hex").read_text())
        for row in self.result["records"]:
            source = bytes.fromhex(self.result["functions"][row["key"]]["body"])
            at, start = row["source_offset"], row["start"]
            expected = linked[at:at+len(source)]
            refs = row["bindings"]
            self.assertEqual(probe["place"](source, start, refs), expected)
            for i in range(len(source)):
                damaged = bytearray(source)
                damaged[i] ^= 1
                if any(r["offset"] <= i < r["offset"]+4 for r in refs):
                    with self.assertRaisesRegex(ValueError, "invalid relocation"):
                        probe["place"](damaged, start, refs)
                else:
                    self.assertNotEqual(probe["place"](damaged, start, refs), expected)

    def test_only_the_terminal_symbol_hash_can_vary(self):
        name = probe["symbol_name"]
        sample = "_ZN9greetings6decode17h0127c68cc5eb6f96E"
        self.assertEqual(name(sample), name(sample.replace("0127", "ffff")))
        self.assertNotEqual(name(sample), name(sample.replace("decode", "encode")))
        for invalid in [sample[:-1], sample + ".extra", sample.replace("0127", "xyz")]:
            with self.assertRaisesRegex(ValueError, "invalid Rust symbol"):
                name(invalid)

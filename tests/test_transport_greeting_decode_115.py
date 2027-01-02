"""Static controls for the aligned but unequal #115 TCP greeting decoder."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-greeting-decode"
probe = runpy.run_path(str(PACKET / "rebuild.py"))


class GreetingDecode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["load_image"]()
        cls.start = probe["START"]
        offset = cls.image.offset(cls.start)
        cls.target = cls.image.blob[offset:offset+414]
        cls.source = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.row = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.relocs = cls.row["object"]["relocations"]

    def test_complete_comparison_is_still_unequal(self):
        actual = probe["measure"](self.image, self.source, self.row["object"])
        self.assertEqual(self.row, actual)
        metrics = actual["comparison"]
        self.assertFalse(metrics["relocation_qualified"])
        self.assertEqual(len(metrics["non_relocation_difference_offsets"]), 34)
        self.assertEqual(metrics["non_relocation_bytes"], 390)
        with self.assertRaises(ValueError):
            probe["compare"](self.source[:-1], self.target, self.relocs)

    def test_no_extra_mask_or_redirected_operand(self):
        check = probe["check_edges"]
        with self.assertRaises(ValueError):
            check(self.target, self.relocs + [dict(offset=102, kind=2, addend=-4)])
        for row in self.relocs:
            changed = bytearray(self.target)
            changed[row["offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "redirected"):
                check(changed, self.relocs)

    def test_every_matching_instruction_byte_is_observable(self):
        metrics = self.row["comparison"]
        for i in set(range(414)) - set(metrics["raw_difference_offsets"]):
            mutated = bytearray(self.source)
            mutated[i] ^= 1
            comparison = probe["compare"](mutated, self.target, self.relocs)
            self.assertIn(i, comparison["non_relocation_difference_offsets"])

    def test_only_the_terminal_symbol_hash_can_vary(self):
        name = probe["symbol_name"]
        sample = "_ZN9greetings6decode17h0127c68cc5eb6f96E"
        self.assertEqual(name(sample), name(sample.replace("0127", "ffff")))
        self.assertNotEqual(name(sample), name(sample.replace("decode", "encode")))
        for invalid in [sample[:-1], sample + ".extra", sample.replace("0127", "xyz")]:
            with self.assertRaisesRegex(ValueError, "invalid Rust symbol"):
                name(invalid)

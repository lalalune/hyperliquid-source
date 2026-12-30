import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import xcr0_composition_static as composition  # noqa: E402


def clean_state(**tainted):
    state = {r: False for r in composition.REGS}
    state.update(tainted)
    return state


class ShldTaintTests(unittest.TestCase):
    def test_shld_carries_source_register_taint_to_destination(self):
        # Pinned suffix instruction at 0x5cae3ae: shld rax,r13,0x1 carries
        # A (r13) bit 63 into C1 bit 0, so r13 value bits flow into rax.
        state, _ = composition._transfer(
            clean_state(r13=True), {}, "shld", "rax,r13,0x1"
        )
        self.assertTrue(state["rax"])

    def test_shrd_carries_source_register_taint_to_destination(self):
        state, _ = composition._transfer(
            clean_state(r13=True), {}, "shrd", "rax,r13,0x1"
        )
        self.assertTrue(state["rax"])

    def test_shld_with_untainted_source_keeps_destination_untainted(self):
        state, _ = composition._transfer(clean_state(), {}, "shld", "rax,r13,0x1")
        self.assertFalse(state["rax"])

    def test_shld_destination_is_a_write(self):
        self.assertEqual(composition.dest_reg("shld", "rax,r13,0x1"), "rax")


if __name__ == "__main__":
    unittest.main()

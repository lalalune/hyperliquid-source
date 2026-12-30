import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import cpuid_field_map_static as fieldmap  # noqa: E402

SRC = frozenset({("src", 0)})


def seeded_state():
    st = fieldmap.ProvState()
    st.V["rbx"][0] = SRC
    st.vals["rax"] = 10
    st.vals["rbx"] = 3
    return st


class SubProvenanceTests(unittest.TestCase):
    def test_sub_carries_subtrahend_provenance_to_destination(self):
        st = seeded_state()
        fieldmap.prov_transfer(st, 0, "sub", "eax,ebx")
        self.assertTrue(SRC <= st.V["rax"][0])

    def test_sub_borrow_carries_lower_bit_provenance_upward(self):
        st = seeded_state()
        fieldmap.prov_transfer(st, 0, "sub", "eax,ebx")
        self.assertTrue(SRC <= st.V["rax"][1])

    def test_sub_updates_flag_provenance_and_constant_value(self):
        st = seeded_state()
        fieldmap.prov_transfer(st, 0, "sub", "eax,ebx")
        self.assertTrue(SRC <= st.zf)
        self.assertTrue(SRC <= st.cf)
        self.assertEqual(st.vals["rax"], 7)

    def test_sub_register_from_itself_is_zero(self):
        st = seeded_state()
        st.V["rax"][0] = SRC
        fieldmap.prov_transfer(st, 0, "sub", "eax,eax")
        self.assertEqual(st.V["rax"][0], fieldmap.EMPTY)
        self.assertEqual(st.vals["rax"], 0)

    def test_sub_rsp_frame_allocation_stays_unmodelled(self):
        st = seeded_state()
        # Stale flag provenance from an earlier comparison: a real
        # sub rsp,0x68 writes ZF/CF, so it must not survive.
        st.zf = SRC
        st.cf = SRC
        fieldmap.prov_transfer(st, 0, "sub", "rsp,0x68")
        self.assertEqual(st.V["rsp"][0], fieldmap.EMPTY)
        self.assertEqual(st.zf, fieldmap.EMPTY)
        self.assertEqual(st.cf, fieldmap.EMPTY)


if __name__ == "__main__":
    unittest.main()

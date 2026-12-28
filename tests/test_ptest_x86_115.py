"""PTEST in the shared x86 interpreter (#115).

``tools/x86_115.py`` decodes the 0F 38 map only for CRC32/MOVBE, so
PTEST (66 0F 38 17) was undecodable. PTEST sets ZF when
``dest & src`` is zero and CF when ``dest & ~src`` is zero, and
clears OF/SF/AF/PF; compilers emit it for vector zero/sign tests.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, setup):
    machine = x86_115.Machine(None)
    setup(machine)
    machine.unsupported_flags.update(("cf", "of", "zf", "sf", "pf", "af"))
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class PtestTests(unittest.TestCase):
    def test_ptest_zero_dest_sets_zf_and_cf(self):
        # 66 0f 38 17 c1: ptest xmm0, xmm1
        def setup(m):
            m.xmm[0] = 0
            m.xmm[1] = 0xF0F0 | 0x0F0F << 64
        machine = step([0x66, 0x0F, 0x38, 0x17, 0xC1], setup)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.of or machine.sf or machine.pf or machine.af)
        self.assertEqual(machine.unsupported_flags, set())

    def test_ptest_overlap_clears_zf_and_cf(self):
        def setup(m):
            m.xmm[0] = 0xFF
            m.xmm[1] = 0x0F
        machine = step([0x66, 0x0F, 0x38, 0x17, 0xC1], setup)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.cf)

    def test_ptest_subset_sets_cf_only(self):
        def setup(m):
            m.xmm[0] = 0x0F
            m.xmm[1] = 0xFF
        machine = step([0x66, 0x0F, 0x38, 0x17, 0xC1], setup)
        self.assertFalse(machine.zf)
        self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()

"""CLFLUSH/CLFLUSHOPT/CLWB in the shared x86 interpreter (#115).

``tools/x86_115.py`` decoded the group-15 fences and the 0F 18 prefetch
hints but not the cache-line maintenance forms CLFLUSH m8 (0F AE /7),
CLFLUSHOPT m8 (66 0F AE /7) and CLWB m8 (66 0F AE /6), so a cache flush
or write-back was undecodable. Like a prefetch hint they change no
interpreter state. XSAVEOPT (0F AE /6 without 66) stays undecodable.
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


class ClflushTests(unittest.TestCase):
    def test_forms_step_without_state_change(self):
        # 0f ae 3b: clflush [rbx]; 66 0f ae 3b: clflushopt [rbx];
        # 66 0f ae 33: clwb [rbx]
        for raw in ([0x0F, 0xAE, 0x3B], [0x66, 0x0F, 0xAE, 0x3B],
                    [0x66, 0x0F, 0xAE, 0x33]):
            machine = x86_115.Machine(None)
            machine.regs[x86_115.RBX] = x86_115.HEAP_BASE
            machine.xmm[0] = 0x1234
            machine.step(x86_115.decode(window(raw), 0))
            self.assertEqual(machine.xmm[0], 0x1234)
            self.assertEqual(machine.regs[x86_115.RBX], x86_115.HEAP_BASE)

    def test_xsaveopt_stays_undecodable(self):
        # 0f ae 33: xsaveopt [rbx] (no 66 prefix) is not CLWB.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xAE, 0x33]), 0)


if __name__ == "__main__":
    unittest.main()

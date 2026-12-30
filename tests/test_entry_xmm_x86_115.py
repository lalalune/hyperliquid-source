import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


class FakeImage:
    def __init__(self, code):
        self.blob = bytes(code) + bytes(64)

    def offset(self, va):
        return va


# xorps xmm0, xmm0; movq rax, xmm0; ret  |  movq rax, xmm0; ret
CODE = [0x0F, 0x57, 0xC0, 0x66, 0x48, 0x0F, 0x7E, 0xC0, 0xC3,
        0x66, 0x48, 0x0F, 0x7E, 0xC0, 0xC3]
MOVQ_RET = 9


class EntryXmmTests(unittest.TestCase):
    def test_entry_xmm_is_poison_on_fresh_machine(self):
        # XMM state is undefined at entry (no XMM arguments are
        # modeled), so reading xmm0 first yields the poison value.
        m = x86_115.Machine(FakeImage(CODE))
        self.assertEqual(m.run(MOVQ_RET, {}), x86_115.POISON)

    def test_reused_machine_does_not_leak_previous_run_xmm(self):
        # run() resets the general registers to poison, but left the
        # XMM file untouched, so a reused Machine leaked the previous
        # run's xmm0 (zeroed here) into the next entry.
        m = x86_115.Machine(FakeImage(CODE))
        self.assertEqual(m.run(0, {}), 0)
        self.assertEqual(m.run(MOVQ_RET, {}), x86_115.POISON)

    def test_in_entry_xmm_writes_still_work_on_reused_machine(self):
        m = x86_115.Machine(FakeImage(CODE))
        self.assertEqual(m.run(MOVQ_RET, {}), x86_115.POISON)
        self.assertEqual(m.run(0, {}), 0)
        self.assertEqual(m.run(0, {}), 0)


if __name__ == "__main__":
    unittest.main()

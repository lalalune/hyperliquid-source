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


def machine(code):
    return x86_115.Machine(FakeImage(code))


SETC_RET = [0x0F, 0x92, 0xC0, 0xC3]          # setc al; ret
LAHF_RET = [0x9F, 0xC3]                      # lahf; ret
STC_RETC = [0xF9, 0xC3]                      # stc; ret


class EntryFlagsTests(unittest.TestCase):
    def test_entry_flag_consumers_refuse_on_fresh_machine(self):
        # Entry status flags are undefined (only DF is ABI-defined),
        # so setc/lahf as the first instruction must refuse instead
        # of reading concrete zero flags.
        with self.assertRaises(x86_115.Halt):
            machine(SETC_RET).run(0, {})
        with self.assertRaises(x86_115.Halt):
            machine(LAHF_RET).run(0, {})

    def test_reused_machine_does_not_leak_previous_run_flags(self):
        # A reused Machine must not let the next entry consume the
        # previous run's flags.
        m = machine(STC_RETC + SETC_RET)
        m.run(0, {})                         # stc; ret leaves CF set
        with self.assertRaises(x86_115.Halt):
            m.run(2, {})                     # setc al; ret at entry

    def test_in_entry_flag_writes_still_work(self):
        # xor eax,eax; setc al; ret -> 0, and stc after xor -> 1,
        # including on a reused machine.
        code = [0x31, 0xC0, 0x0F, 0x92, 0xC0, 0xC3,
                0x31, 0xC0, 0xF9, 0x0F, 0x92, 0xC0, 0xC3]
        m = machine(code)
        self.assertEqual(m.run(0, {}), 0)
        self.assertEqual(m.run(6, {}), 1)
        self.assertEqual(m.run(0, {}), 0)


if __name__ == "__main__":
    unittest.main()

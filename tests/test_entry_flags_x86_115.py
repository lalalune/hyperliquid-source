import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402

BASE = 0x1000
# Entry points inside one fake code blob.
STC_RET = BASE          # stc; ret
SETC_RET = BASE + 0x10  # setc al; ret
LAHF_RET = BASE + 0x20  # lahf; ret
XOR_SETC_RET = BASE + 0x30  # xor eax, eax; setc al; ret
STC_SETC_RET = BASE + 0x40  # stc; setc al; ret
DIV_RET = BASE + 0x50   # xor edx, edx; mov eax, 10; mov ecx, 2; div ecx; ret


class FakeImage:
    def __init__(self):
        blob = bytearray(0x90 for _ in range(0x100))
        blob[0x00:0x02] = b"\xf9\xc3"
        blob[0x10:0x14] = b"\x0f\x92\xc0\xc3"
        blob[0x20:0x22] = b"\x9f\xc3"
        blob[0x30:0x36] = b"\x31\xc0\x0f\x92\xc0\xc3"
        blob[0x40:0x45] = b"\xf9\x0f\x92\xc0\xc3"
        blob[0x50:0x5e] = b"\x31\xd2\xb8\x0a\x00\x00\x00\xb9\x02\x00\x00\x00\xf7\xf1\xc3"
        self.blob = bytes(blob)

    def offset(self, va):
        return va - BASE


def machine():
    return x86_115.Machine(FakeImage())


class EntryFlagsTests(unittest.TestCase):
    """run() poisons the general registers and clears DF (the one
    flag the ABI defines at entry), but the status flags used to
    leak from the previous run on the same Machine: a fresh machine
    answered setc/lahf at entry with concrete zero flags, and after
    an stc/div run the same entry silently consumed the stale CF or
    refused on the stale unsupported set. Entry status flags are
    undefined, so consumers must refuse until the code sets them."""

    def test_setc_at_entry_refuses_fresh_and_reused(self):
        fresh = machine()
        with self.assertRaises(x86_115.Halt):
            fresh.run(SETC_RET, {})
        reused = machine()
        reused.run(STC_RET, {})
        with self.assertRaises(x86_115.Halt):
            reused.run(SETC_RET, {})

    def test_lahf_at_entry_refuses_fresh_and_reused(self):
        fresh = machine()
        with self.assertRaises(x86_115.Halt):
            fresh.run(LAHF_RET, {})
        reused = machine()
        reused.run(DIV_RET, {})  # div poisons every status flag
        with self.assertRaises(x86_115.Halt):
            reused.run(LAHF_RET, {})

    def test_flags_set_inside_entry_still_work(self):
        self.assertEqual(machine().run(XOR_SETC_RET, {}) & 0xFF, 0)
        self.assertEqual(machine().run(STC_SETC_RET, {}) & 0xFF, 1)
        # And on a reused machine, in-entry flag writes win over the
        # poisoned entry state.
        reused = machine()
        reused.run(STC_RET, {})
        self.assertEqual(reused.run(XOR_SETC_RET, {}) & 0xFF, 0)


if __name__ == "__main__":
    unittest.main()

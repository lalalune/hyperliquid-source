import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import evm_l1_to_evm_transfer_115 as l1  # noqa: E402
import evm_wei_user_record_115 as wei  # noqa: E402

TOOLS = (l1, wei)
BASE = 0x1000


class FakeImage:
    def __init__(self, code):
        self._code = bytes(code)
        self.relative = {}

    def code(self, va, count):
        chunk = self._code[va - BASE:va - BASE + count]
        return chunk + bytes(max(0, count - len(chunk)))

    def read(self, va, size):
        return self.code(va, size)

    def section_of(self, va):
        return (None, None)


class FenceTests(unittest.TestCase):
    def test_decode_fences(self):
        for tool in TOOLS:
            for raw, name in ((b"\x0f\xae\xe8", "lfence"),
                              (b"\x0f\xae\xf0", "mfence"),
                              (b"\x0f\xae\xf8", "sfence")):
                with self.subTest(tool=tool.__name__, fence=name):
                    form = tool.decode(raw + bytes(13), BASE)
                    self.assertEqual(form["op"], 0x0FAE)
                    self.assertEqual(form["fence"], name)
                    self.assertEqual(form["len"], 3)

    def test_other_group15_forms_refused(self):
        for tool in TOOLS:
            for raw in (b"\x0f\xae\x00",   # fxsave [rax]
                        b"\x0f\xae\xe9",   # lfence spelling with r/m != 0
                        b"\xf3\x0f\xae\xf0",
                        b"\xf2\x0f\xae\xf0",
                        b"\x66\x0f\xae\xf0"):
                with self.subTest(tool=tool.__name__, raw=raw.hex()):
                    with self.assertRaises(tool.ToolError):
                        tool.decode(raw + bytes(13), BASE)

    def test_fences_execute_without_touching_state(self):
        # lfence; mfence; sfence; mov eax, 42; ret
        code = b"\x0f\xae\xe8\x0f\xae\xf0\x0f\xae\xf8\xb8\x2a\x00\x00\x00\xc3"
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(FakeImage(code))
                machine.regs[0] = 0xDEAD_BEEF_0000_0001
                machine.regs[3] = 0x1122_3344_5566_7788
                machine.zf = machine.cf = machine.sf = machine.pf = True
                rsp = machine.regs[4]
                machine.run(BASE)
                self.assertEqual(machine.regs[0], 42)
                self.assertEqual(machine.regs[3], 0x1122_3344_5566_7788)
                self.assertTrue(machine.zf and machine.cf
                                and machine.sf and machine.pf)
                self.assertEqual(machine.regs[4], rsp)


if __name__ == "__main__":
    unittest.main()

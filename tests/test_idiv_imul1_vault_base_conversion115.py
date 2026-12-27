import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "vault_base_conversion115", ROOT / "tools" / "vault_base_conversion115.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


class _Image:
    def relative(self):
        return {}


def decode(code):
    return tool.decode(lambda va, n: code + bytes(16), 0x1000)


class IdivTests(unittest.TestCase):
    def test_decode_group3_slash7(self):
        # F6/F7 /7 is IDIV; these copies decoded /2-/6 only and
        # raised "unsupported group 3 opcode" for /7.
        self.assertEqual(decode(bytes([0xF6, 0xF9])).op, "idiv")
        row = decode(bytes([0xF7, 0xF9]))
        self.assertEqual((row.op, row.width), ("idiv", 4))
        row = decode(bytes([0x48, 0xF7, 0xF9]))
        self.assertEqual((row.op, row.width), ("idiv", 8))

    def test_idiv32_truncates_toward_zero(self):
        machine = tool.Machine(_Image())
        machine.regs[tool.RDX] = 0xFFFFFFFF
        machine.regs[tool.RAX] = (-100) & 0xFFFFFFFF
        machine.regs[tool.RCX] = 7
        machine.step(decode(bytes([0xF7, 0xF9])))  # idiv ecx
        self.assertEqual(machine.regs[tool.RAX], (-14) & 0xFFFFFFFF)
        self.assertEqual(machine.regs[tool.RDX], (-2) & 0xFFFFFFFF)

    def test_idiv8_uses_ax_and_preserves_rdx(self):
        machine = tool.Machine(_Image())
        machine.regs[tool.RAX] = 0x1122334455660000 | ((-100) & 0xFFFF)
        machine.regs[tool.RDX] = 0xA5A5A5A5A5A5A5A5
        machine.regs[tool.RCX] = 7
        machine.step(decode(bytes([0xF6, 0xF9])))  # idiv cl
        self.assertEqual(machine.regs[tool.RAX] & 0xFF, (-14) & 0xFF)
        self.assertEqual((machine.regs[tool.RAX] >> 8) & 0xFF, (-2) & 0xFF)
        self.assertEqual(machine.regs[tool.RAX] >> 16, 0x112233445566)
        self.assertEqual(machine.regs[tool.RDX], 0xA5A5A5A5A5A5A5A5)

    def test_idiv_zero_and_overflow_halt(self):
        machine = tool.Machine(_Image())
        machine.regs[tool.RAX] = 100
        machine.regs[tool.RCX] = 0
        with self.assertRaises(tool.Halt):
            machine.step(decode(bytes([0xF7, 0xF9])))
        machine.regs[tool.RAX] = (-128) & 0xFFFF
        machine.regs[tool.RCX] = 0xFF  # -1: quotient 128 overflows AL
        with self.assertRaises(tool.Halt):
            machine.step(decode(bytes([0xF6, 0xF9])))


class Imul1Tests(unittest.TestCase):
    def test_decode_and_execute_imul1(self):
        # F6/F7 /5 is IMUL r/m; these copies rejected it too.
        self.assertEqual(decode(bytes([0xF7, 0xE9])).op, "imul1")
        machine = tool.Machine(_Image())
        machine.regs[tool.RAX] = (-6) & 0xFFFFFFFF
        machine.regs[tool.RCX] = 7
        machine.step(decode(bytes([0xF7, 0xE9])))  # imul ecx
        self.assertEqual(machine.regs[tool.RAX], (-42) & 0xFFFFFFFF)
        self.assertEqual(machine.regs[tool.RDX], 0xFFFFFFFF)
        self.assertFalse(machine.cf)
        machine.regs[tool.RAX] = 0x1122334455660000 | ((-6) & 0xFF)
        machine.regs[tool.RDX] = 0xA5A5A5A5A5A5A5A5
        machine.step(decode(bytes([0xF6, 0xE9])))  # imul cl: AX = AL * CL
        self.assertEqual(machine.regs[tool.RAX] & 0xFFFF, (-42) & 0xFFFF)
        self.assertEqual(machine.regs[tool.RDX], 0xA5A5A5A5A5A5A5A5)


if __name__ == "__main__":
    unittest.main()

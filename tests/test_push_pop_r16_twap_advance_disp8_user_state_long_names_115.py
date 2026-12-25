import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115  # noqa: E402
import user_state_long_names_115  # noqa: E402

NAME_VA = 0x9000
FNAME_VA = 0x9100
VTABLE_VA = 0x9200


def decode(code):
    data = bytes(code) + b"\x90" * 16
    return twap_advance_115.decode(lambda va, n: data[:n], 0x1000)


class PushPopR16Tests(unittest.TestCase):
    def test_66_push_pop_decode_width_2(self):
        row = decode([0x66, 0x50])
        self.assertEqual((row.op, row.a, row.width, row.size),
                         ("push", ("r", 0), 2, 2))
        row = decode([0x66, 0x41, 0x58])
        self.assertEqual((row.op, row.a, row.width, row.size),
                         ("pop", ("r", 8), 2, 3))
        # REX.W wins over the operand-size prefix; plain forms stay 8.
        self.assertEqual(decode([0x66, 0x48, 0x50]).width, 8)
        self.assertEqual(decode([0x50]).width, 8)
        self.assertEqual(decode([0x58]).width, 8)

    def test_66_push_pop_execute_two_byte_stack_slot(self):
        machine = twap_advance_115.Machine.__new__(twap_advance_115.Machine)
        machine.regs = [0] * 16
        machine.memory = twap_advance_115.Memory(None)
        heap_base = twap_advance_115.STACK_TOP - 0x8100
        machine.regs[twap_advance_115.RSP] = heap_base + 0x8000
        machine.regs[0] = 0xDEADBEEF12345678
        machine.step(decode([0x66, 0x50]))  # push ax
        self.assertEqual(machine.regs[twap_advance_115.RSP],
                         heap_base + 0x8000 - 2)
        self.assertEqual(
            machine.memory.read(heap_base + 0x8000 - 2, 2), 0x5678)
        machine.regs[1] = 0x1111111111111111
        machine.step(decode([0x66, 0x59]))  # pop cx
        self.assertEqual(machine.regs[twap_advance_115.RSP],
                         heap_base + 0x8000)
        # A 16-bit pop preserves bits 63..16 of the destination.
        self.assertEqual(machine.regs[1], 0x1111111111115678)


def build_window(value_disp8=0x10, flen_push=1):
    start, end = user_state_long_names_115.POSITION_WINDOW
    code = bytearray()

    def lea_rip(reg_modrm, target):
        pos = len(code)
        disp = target - (start + pos + 7)
        code.extend(bytes([0x48, 0x8D, reg_modrm]) + struct.pack("<i", disp))

    # Remaining args: vtable0, then groups 1..4 (fname, flen, value, vtable).
    # Pushed first so the rcx scratch lea does not clobber group 0's fname.
    args = [("const", VTABLE_VA)]
    for group in range(4):
        args.append(("const", FNAME_VA))
        args.append(("imm", flen_push if group == 0 else 1))
        args.append(("item", value_disp8 if group == 0 else 0x20))
        args.append(("const", VTABLE_VA))
    for kind, value in reversed(args):
        if kind == "const":
            lea_rip(0x0D, value)              # lea rcx, [rip+..]
            code.append(0x51)                 # push rcx
        elif kind == "imm":
            code.extend(bytes([0x6A, value & 0xFF]))  # push imm8
        else:
            code.extend(bytes([0x49, 0x8D, 0x4A, value & 0xFF]))
            code.append(0x51)                 # push rcx
    lea_rip(0x35, NAME_VA)                    # lea rsi, [rip+..] "Position"
    code.extend(bytes.fromhex("ba08000000"))  # mov edx, 8
    lea_rip(0x0D, FNAME_VA)                   # lea rcx, fname (group 0)
    code.extend(bytes.fromhex("41b801000000"))  # mov r8d, 1 (flen)
    code.extend(bytes([0x4D, 0x8D, 0x4A, 0x10]))  # lea r9, [r10+0x10]
    while len(code) < end - start:
        code.extend(bytes.fromhex("4889c7"))  # mov rdi, rax (padding)
    assert len(code) == end - start, len(code)
    return bytes(code)


def decode_field5(code):
    start, _end = user_state_long_names_115.POSITION_WINDOW

    def fake_read_va(data, va, size):
        if va == start:
            return code + b"\x90" * 6
        if va == NAME_VA:
            return b"Position"[:size]
        if va == FNAME_VA:
            return b"f" * size
        if va == VTABLE_VA + 8:
            return struct.pack("<Q", 0x30)
        raise ValueError("unexpected read %#x" % va)

    original = user_state_long_names_115.read_va
    user_state_long_names_115.read_va = fake_read_va
    try:
        return user_state_long_names_115.decode_field5(b"\x00")
    finally:
        user_state_long_names_115.read_va = original


class Disp8SignTests(unittest.TestCase):
    def test_lea_disp8_is_sign_extended(self):
        _name, fields = decode_field5(build_window(value_disp8=0xF8))
        self.assertEqual(fields[1]["offset"], -8)
        _name, fields = decode_field5(build_window(value_disp8=0x10))
        self.assertEqual(fields[1]["offset"], 0x10)

    def test_push_imm8_length_is_sign_extended_and_refused(self):
        # push imm8 0xff sign-extends to -1, not a 255-byte field name.
        with self.assertRaises(ValueError):
            decode_field5(build_window(flen_push=0xFF))


if __name__ == "__main__":
    unittest.main()

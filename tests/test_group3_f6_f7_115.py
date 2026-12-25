"""Group-3 F6/F7 decoding/execution in the fees-credit tools (#115).

fees_credit_caller_115 decoded /2-/6 but refused /7 IDIV;
fees_credit_distribution_115 decoded only F6 /0 TEST and F7 /3 NEG,
/4 MUL.  Both must decode the full group (TEST imm /0-/1, NOT, NEG,
MUL, IMUL, DIV, IDIV) and execute it with x86 operand-size rules:
byte forms use AX (AL/AH) and leave RDX alone, wider forms use
RDX:RAX, IDIV truncates toward zero, and a zero divisor or an
out-of-range quotient faults instead of wrapping.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLER = load("fees_credit_caller_115")
DIST = load("fees_credit_distribution_115")
U64 = (1 << 64) - 1


def caller_decode(code):
    padded = bytes(code) + b"\x90" * 16
    return CALLER.decode(lambda va, n: padded[:n], 0x1000)


def caller_step(code, regs):
    machine = CALLER.Machine(None)
    machine.regs = list(regs)
    machine.step(caller_decode(code))
    return machine


def dist_decode(code):
    return DIST.decode_one(bytes(code) + b"\x90" * 16, 0, 0x1000)


def dist_run(codes, regs):
    insns, va = [], 0x1000
    for code in codes:
        ins = DIST.decode_one(bytes(code) + b"\x90" * 16, 0, va)
        insns.append(ins)
        va += ins.size
    insns.append(DIST.decode_one(b"\xc3" + b"\x90" * 16, 0, va))
    machine = DIST.Machine(None, insns)
    machine.regs = list(regs)
    machine.run(0x1000)
    return machine


class CallerGroup3(unittest.TestCase):
    def test_decode_idiv(self):
        row = caller_decode(b"\x48\xf7\xf9")          # idiv rcx
        self.assertEqual((row.op, row.width, row.size), ("idiv", 8, 3))
        row = caller_decode(b"\xf6\xf9")              # idiv cl
        self.assertEqual((row.op, row.width, row.size), ("idiv", 1, 2))

    def test_idiv64_truncates_toward_zero(self):
        regs = [0] * 16
        regs[0], regs[2], regs[1] = (-100) & U64, U64, 7
        machine = caller_step(b"\x48\xf7\xf9", regs)
        self.assertEqual(machine.regs[0], (-14) & U64)
        self.assertEqual(machine.regs[2], (-2) & U64)

    def test_idiv8_uses_ax_and_leaves_rdx(self):
        regs = [0] * 16
        regs[0], regs[2], regs[1] = 0x1234_0000_FF9C, 0xDEAD, 7   # AX = -100
        machine = caller_step(b"\xf6\xf9", regs)
        self.assertEqual(machine.regs[0] & 0xFFFF, 0xFEF2)        # AH=-2, AL=-14
        self.assertEqual(machine.regs[0] >> 16, 0x1234_0000)
        self.assertEqual(machine.regs[2], 0xDEAD)

    def test_idiv_faults(self):
        regs = [0] * 16
        regs[0], regs[2], regs[1] = 1 << 63, U64, U64             # INT64_MIN / -1
        with self.assertRaises(CALLER.Halt):
            caller_step(b"\x48\xf7\xf9", regs)
        regs[1] = 0
        with self.assertRaises(CALLER.Halt):
            caller_step(b"\x48\xf7\xf9", regs)


class DistGroup3(unittest.TestCase):
    def test_decode_full_group(self):
        names = ["test", "test", "not", "neg", "mul", "imul1", "div", "idiv"]
        for kind, name in enumerate(names):
            modrm = 0xC0 | kind << 3 | 1                          # r/m = rcx/cl
            extra = b"\x05" if kind < 2 else b""
            ins = dist_decode(bytes([0xF6, modrm]) + extra)
            self.assertEqual((ins.op, ins.width), (name, 8), kind)
            extra = b"\x05\x00\x00\x00" if kind < 2 else b""
            ins = dist_decode(bytes([0x48, 0xF7, modrm]) + extra)
            self.assertEqual((ins.op, ins.width), (name, 64), kind)
        ins = dist_decode(b"\x66\xf7\xc0\x05\x00")                # test ax, 5
        self.assertEqual((ins.op, ins.width, ins.size), ("test", 16, 5))

    def test_idiv64_and_not(self):
        regs = [0] * 16
        regs[0], regs[2], regs[1] = (-100) & U64, U64, 7
        machine = dist_run([b"\x48\xf7\xf9", b"\x48\xf7\xd1"], regs)  # idiv rcx; not rcx
        self.assertEqual(machine.regs[0], (-14) & U64)
        self.assertEqual(machine.regs[2], (-2) & U64)
        self.assertEqual(machine.regs[1], (~7) & U64)

    def test_byte_forms_use_ax_and_leave_rdx(self):
        regs = [0] * 16
        regs[0], regs[2], regs[1] = 0x1234_0000_FF9C, 0xDEAD, 7   # AX = -100
        machine = dist_run([b"\xf6\xf9"], regs)                   # idiv cl
        self.assertEqual(machine.regs[0] & 0xFFFF, 0xFEF2)
        self.assertEqual(machine.regs[2], 0xDEAD)
        regs[0], regs[1] = 200, 3
        machine = dist_run([b"\xf6\xe1"], regs)                   # mul cl: AX=600
        self.assertEqual(machine.regs[0] & 0xFFFF, 600)
        self.assertTrue(machine.cf and machine.of)
        self.assertEqual(machine.regs[2], 0xDEAD)
        regs[0], regs[1] = 0xF6, 7                                # AL=-10
        machine = dist_run([b"\xf6\xe9"], regs)                   # imul cl: AX=-70
        self.assertEqual(machine.regs[0] & 0xFFFF, (-70) & 0xFFFF)
        self.assertFalse(machine.cf)

    def test_div_and_faults(self):
        regs = [0] * 16
        regs[0], regs[2], regs[1] = 100, 0, 7
        machine = dist_run([b"\x48\xf7\xf1"], regs)               # div rcx
        self.assertEqual((machine.regs[0], machine.regs[2]), (14, 2))
        regs[1] = 0
        with self.assertRaises(DIST.Unmodelled):
            dist_run([b"\x48\xf7\xf1"], regs)
        regs[0], regs[2], regs[1] = 1 << 63, U64, U64             # INT64_MIN / -1
        with self.assertRaises(DIST.Unmodelled):
            dist_run([b"\x48\xf7\xf9"], regs)


if __name__ == "__main__":
    unittest.main()

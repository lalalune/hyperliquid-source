import importlib.util
import pathlib
import struct
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bits(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


# Upper 96 bits of the destination are preserved; only the low
# single-precision lane is written.
KEEP = 0x1122334455667788_99AABBCC_00000000


class Cvtsi2ssFeesCreditTest(unittest.TestCase):
    def test_caller(self):
        m = load("fees_credit_caller_115")
        row = m.decode(lambda va, n: bytes.fromhex("f30f2aca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("cvtsi2ss", 4, ("x", 1), ("r", 2)))
        row = m.decode(lambda va, n: bytes.fromhex("f3440f2aca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a), ("cvtsi2ss", 5, ("x", 9)))
        # int32 source: -3 converts exactly, upper lanes preserved.
        machine = m.Machine(None)
        machine.xmm[1] = KEEP
        machine.regs[2] = (-3) & 0xFFFFFFFF
        machine.step(m.decode(lambda va, n: bytes.fromhex("f30f2aca").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], KEEP | bits(-3.0))
        # 2**24 + 1 is a midpoint: round-to-nearest-even gives 2**24.
        machine = m.Machine(None)
        machine.xmm[1] = KEEP
        machine.regs[2] = (1 << 24) + 1
        machine.step(m.decode(lambda va, n: bytes.fromhex("f30f2aca").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], KEEP | bits(float(1 << 24)))
        # REX.W int64 source from memory: -2**31 converts exactly.
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE
        machine.memory.write(m.HEAP_BASE, 8, (-(1 << 31)) & 0xFFFFFFFFFFFFFFFF)
        machine.xmm[1] = KEEP
        machine.step(m.decode(lambda va, n: bytes.fromhex("f3480f2a08").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], KEEP | bits(-2147483648.0))
        # F2 form stays CVTSI2SD, not CVTSI2SS.
        row = m.decode(lambda va, n: bytes.fromhex("f20f2aca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual(row.op, "cvtsi2sd")

    def test_distribution(self):
        m = load("fees_credit_distribution_115")
        ins = m.decode_one(bytes.fromhex("f30f2aca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.ops[0]), ("cvtsi2ss", 4, ("x", 1)))
        ins = m.decode_one(bytes.fromhex("f3440f2aca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.ops[0], ("x", 9))
        keep = [KEEP & 0xFFFFFFFFFFFFFFFF, KEEP >> 64]
        machine = m.Machine(None, [])
        machine.xmm[1] = list(keep)
        machine.regs[2] = (-3) & 0xFFFFFFFF
        machine.do_sse(m.decode_one(bytes.fromhex("f30f2aca") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], [keep[0] | bits(-3.0), keep[1]])
        machine = m.Machine(None, [])
        machine.xmm[1] = list(keep)
        machine.regs[2] = (1 << 24) + 1
        machine.do_sse(m.decode_one(bytes.fromhex("f30f2aca") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], [keep[0] | bits(float(1 << 24)), keep[1]])
        # REX.W int64 source from memory: -2**31 converts exactly.
        machine = m.Machine(None, [])
        arena = machine.arena(0x100, strict=False)
        machine.regs[0] = arena.base
        machine.store(arena.base, 8, (-(1 << 31)) & 0xFFFFFFFFFFFFFFFF)
        machine.xmm[1] = list(keep)
        machine.do_sse(m.decode_one(bytes.fromhex("f3480f2a08") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], [keep[0] | bits(-2147483648.0), keep[1]])
        # F2 form stays CVTSI2SD, not CVTSI2SS.
        ins = m.decode_one(bytes.fromhex("f20f2aca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.op, "cvtsi2sd")


if __name__ == "__main__":
    unittest.main()

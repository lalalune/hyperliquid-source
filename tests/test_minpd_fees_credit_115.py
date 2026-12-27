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
    return struct.unpack("<Q", struct.pack("<d", x))[0]


NAN_PAYLOAD = 0x7FF8000000000001
# Lane 0: 3.5 vs -1.25 -> -1.25.  Lane 1: NaN vs 2.0 -> second (2.0);
# and -0.0 vs +0.0 -> second (+0.0), checked separately below.
DST = (bits(3.5), NAN_PAYLOAD)
SRC = (bits(-1.25), bits(2.0))
WANT = (bits(-1.25), bits(2.0))


class MinpdFeesCreditTest(unittest.TestCase):
    def test_caller(self):
        m = load("fees_credit_caller_115")
        row = m.decode(lambda va, n: bytes.fromhex("660f5dca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("minpd", 4, ("x", 1), ("x", 2)))
        row = m.decode(lambda va, n: bytes.fromhex("66450f5dca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("minpd", 5, ("x", 9), ("x", 10)))
        machine = m.Machine(None)
        machine.xmm[1] = DST[0] | DST[1] << 64
        machine.xmm[2] = SRC[0] | SRC[1] << 64
        machine.step(m.decode(lambda va, n: bytes.fromhex("660f5dca").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], WANT[0] | WANT[1] << 64)
        # Memory form and signed-zero equality (second operand wins).
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE
        machine.memory.write(m.HEAP_BASE, 16, bits(7.0) | bits(0.0) << 64)
        machine.xmm[1] = bits(9.0) | bits(-0.0) << 64
        machine.step(m.decode(lambda va, n: bytes.fromhex("660f5d08").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], bits(7.0) | bits(0.0) << 64)

    def test_distribution(self):
        m = load("fees_credit_distribution_115")
        ins = m.decode_one(bytes.fromhex("660f5dca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.ops),
                         ("minpd", 4, (("x", 1), ("x", 2))))
        ins = m.decode_one(bytes.fromhex("66450f5dca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.ops, (("x", 9), ("x", 10)))
        machine = m.Machine(None, [])
        machine.xmm[1] = list(DST)
        machine.xmm[2] = list(SRC)
        machine.do_sse(m.decode_one(bytes.fromhex("660f5dca") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], list(WANT))
        # Memory form and signed-zero equality (second operand wins).
        machine = m.Machine(None, [])
        arena = machine.arena(0x100, strict=False)
        machine.regs[0] = arena.base
        machine.store(arena.base, 8, bits(7.0))
        machine.store(arena.base + 8, 8, bits(0.0))
        machine.xmm[1] = [bits(9.0), bits(-0.0)]
        machine.do_sse(m.decode_one(bytes.fromhex("660f5d08") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], [bits(7.0), bits(0.0)])
        # F2 form stays MINSD, not MINPD.
        ins = m.decode_one(bytes.fromhex("f20f5dca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.op, "minsd")


if __name__ == "__main__":
    unittest.main()

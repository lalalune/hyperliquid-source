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


# Lanes: 3.75-2.25=1.5; -2.25 - -2.25=+0.0; inf - inf = indefinite QNaN;
# signalling NaN (payload 1) is quieted with its payload kept.
DST = (bits(3.75), bits(-2.25), 0x7F800000, 0x7F800001)
SRC = (bits(2.25), bits(-2.25), 0x7F800000, bits(1.0))
WANT = (bits(1.5), bits(0.0), 0xFFC00000, 0x7FC00001)


def pack128(lanes):
    return sum(lane << (32 * i) for i, lane in enumerate(lanes))


def pack64pair(lanes):
    return [lanes[0] | lanes[1] << 32, lanes[2] | lanes[3] << 32]


class SubpsFeesCreditTest(unittest.TestCase):
    def test_caller(self):
        m = load("fees_credit_caller_115")
        row = m.decode(lambda va, n: bytes.fromhex("0f5cca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("subps", 3, ("x", 1), ("x", 2)))
        row = m.decode(lambda va, n: bytes.fromhex("450f5cca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("subps", 4, ("x", 9), ("x", 10)))
        machine = m.Machine(None)
        machine.xmm[1] = pack128(DST)
        machine.xmm[2] = pack128(SRC)
        machine.step(m.decode(lambda va, n: bytes.fromhex("0f5cca").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], pack128(WANT))
        # Memory form.
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE
        machine.memory.write(m.HEAP_BASE, 16, pack128(SRC))
        machine.xmm[1] = pack128(DST)
        machine.step(m.decode(lambda va, n: bytes.fromhex("0f5c08").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], pack128(WANT))
        # Prefixed forms stay SUBSS / SUBPD, not SUBPS.
        row = m.decode(lambda va, n: bytes.fromhex("f30f5cca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual(row.op, "subss")
        row = m.decode(lambda va, n: bytes.fromhex("660f5cca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual(row.op, "subpd")

    def test_distribution(self):
        m = load("fees_credit_distribution_115")
        ins = m.decode_one(bytes.fromhex("0f5cca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.ops),
                         ("subps", 3, (("x", 1), ("x", 2))))
        ins = m.decode_one(bytes.fromhex("450f5cca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.ops, (("x", 9), ("x", 10)))
        machine = m.Machine(None, [])
        machine.xmm[1] = pack64pair(DST)
        machine.xmm[2] = pack64pair(SRC)
        machine.do_sse(m.decode_one(bytes.fromhex("0f5cca") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], pack64pair(WANT))
        # Memory form.
        machine = m.Machine(None, [])
        arena = machine.arena(0x100, strict=False)
        machine.regs[0] = arena.base
        lo, hi = pack64pair(SRC)
        machine.store(arena.base, 8, lo)
        machine.store(arena.base + 8, 8, hi)
        machine.xmm[1] = pack64pair(DST)
        machine.do_sse(m.decode_one(bytes.fromhex("0f5c08") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], pack64pair(WANT))
        # Prefixed forms stay SUBSD / SUBPD, not SUBPS.
        ins = m.decode_one(bytes.fromhex("f20f5cca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.op, "subsd")
        ins = m.decode_one(bytes.fromhex("660f5cca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.op, "subpd")


if __name__ == "__main__":
    unittest.main()

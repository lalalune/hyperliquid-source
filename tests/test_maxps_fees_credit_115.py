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


# Lanes: max(3.0, 2.0)=3.0 (destination kept); max(-2.0, -1.0)=-1.0
# (source kept); a NaN destination yields the source lane; equal
# signed zeros yield the source (+0.0), per the strict-greater rule.
DST = (bits(3.0), bits(-2.0), 0x7FC00001, 0x80000000)
SRC = (bits(2.0), bits(-1.0), bits(1.5), 0x00000000)
WANT = (bits(3.0), bits(-1.0), bits(1.5), 0x00000000)


def pack128(lanes):
    return sum(lane << (32 * i) for i, lane in enumerate(lanes))


def pack64pair(lanes):
    return [lanes[0] | lanes[1] << 32, lanes[2] | lanes[3] << 32]


class MaxpsFeesCreditTest(unittest.TestCase):
    def test_caller(self):
        m = load("fees_credit_caller_115")
        row = m.decode(lambda va, n: bytes.fromhex("0f5fca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("maxps", 3, ("x", 1), ("x", 2)))
        row = m.decode(lambda va, n: bytes.fromhex("450f5fca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual((row.op, row.size, row.a, row.b), ("maxps", 4, ("x", 9), ("x", 10)))
        machine = m.Machine(None)
        machine.xmm[1] = pack128(DST)
        machine.xmm[2] = pack128(SRC)
        machine.step(m.decode(lambda va, n: bytes.fromhex("0f5fca").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], pack128(WANT))
        machine = m.Machine(None)
        machine.regs[0] = m.HEAP_BASE
        machine.memory.write(m.HEAP_BASE, 16, pack128(SRC))
        machine.xmm[1] = pack128(DST)
        machine.step(m.decode(lambda va, n: bytes.fromhex("0f5f08").ljust(n, b"\x90"), 0x1000))
        self.assertEqual(machine.xmm[1], pack128(WANT))
        # Prefixed forms stay MAXSS / MAXPD, not MAXPS.
        row = m.decode(lambda va, n: bytes.fromhex("f30f5fca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual(row.op, "maxss")
        row = m.decode(lambda va, n: bytes.fromhex("660f5fca").ljust(n, b"\x90"), 0x1000)
        self.assertEqual(row.op, "maxpd")

    def test_distribution(self):
        m = load("fees_credit_distribution_115")
        ins = m.decode_one(bytes.fromhex("0f5fca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.ops),
                         ("maxps", 3, (("x", 1), ("x", 2))))
        ins = m.decode_one(bytes.fromhex("450f5fca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.ops, (("x", 9), ("x", 10)))
        machine = m.Machine(None, [])
        machine.xmm[1] = pack64pair(DST)
        machine.xmm[2] = pack64pair(SRC)
        machine.do_sse(m.decode_one(bytes.fromhex("0f5fca") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], pack64pair(WANT))
        machine = m.Machine(None, [])
        arena = machine.arena(0x100, strict=False)
        machine.regs[0] = arena.base
        lo, hi = pack64pair(SRC)
        machine.store(arena.base, 8, lo)
        machine.store(arena.base + 8, 8, hi)
        machine.xmm[1] = pack64pair(DST)
        machine.do_sse(m.decode_one(bytes.fromhex("0f5f08") + b"\x90" * 8, 0, 0x1000))
        self.assertEqual(machine.xmm[1], pack64pair(WANT))
        # Prefixed form stays MAXSD, not MAXPS.
        ins = m.decode_one(bytes.fromhex("f20f5fca") + b"\x90" * 8, 0, 0x1000)
        self.assertEqual(ins.op, "maxsd")


if __name__ == "__main__":
    unittest.main()

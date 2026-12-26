import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115  # noqa: E402
import evm_blake2f_compress115  # noqa: E402
import fees_credit_caller_115  # noqa: E402
import funding_premium115  # noqa: E402
import funding_rate115  # noqa: E402

MODS = (bridge_eth_event_wire_115, evm_blake2f_compress115, fees_credit_caller_115, funding_premium115, funding_rate115,)


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def words(values):
    return sum(w << (16 * i) for i, w in enumerate(values))


class PshufhwPunpckhqdqTests(unittest.TestCase):
    """F2 0F 70 is PSHUFHW (shuffle the high words, copy the low
    qword) and F3 0F 70 is PSHUFLW (the mirror image); 66 0F 6C is
    PUNPCKHQDQ (interleave the high qwords) and 66 0F 6D is
    PUNPCKLQDQ. These copies decoded F2 0F 70 as the low-word
    shuffle, rejected F3 0F 70, decoded 66 0F 6C as the low-qword
    interleave and decoded 66 0F 6D as the high-qword interleave (swapped) (Intel SDM Vol. 2)."""

    def test_pshufhw_pshuflw_pshufd(self):
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        cases = [
            (bytes.fromhex("f20f70c11b"), "pshufhw",
             words([10, 11, 12, 13, 23, 22, 21, 20])),
            (bytes.fromhex("f30f70c11b"), "pshuflw",
             words([13, 12, 11, 10, 20, 21, 22, 23])),
            (bytes.fromhex("660f70c11b"), "pshufd",
             sum(w << (32 * i) for i, w in enumerate(
                 [23 << 16 | 22, 21 << 16 | 20, 13 << 16 | 12, 11 << 16 | 10]))),
        ]
        for mod in MODS:
            for raw, op, expected in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    self.assertEqual(run(mod, raw, {1: src}).xmm[0], expected)

    def test_punpckhqdq_punpcklqdq(self):
        a = (0xAAAA << 64) | 0x1111
        b = (0xBBBB << 64) | 0x2222
        cases = [
            (bytes.fromhex("660f6cc1"), "punpckhqdq", (0xBBBB << 64) | 0xAAAA),
            (bytes.fromhex("660f6dc1"), "punpcklqdq", (0x2222 << 64) | 0x1111),
        ]
        for mod in MODS:
            for raw, op, expected in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    self.assertEqual(run(mod, raw, {0: a, 1: b}).xmm[0], expected)


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vmovd xmm1, eax (load, canonical 2-byte VEX, opcode 6E)
LOAD = [0xC5, 0xF9, 0x6E, 0xC8]
# vmovd eax, xmm1 (store, opcode 7E)
STORE = [0xC5, 0xF9, 0x7E, 0xC8]

DIRTY = int.from_bytes(b"\xa5" * 16, "little")


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovd", ("x", 1), ("r", 0), None, 4))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovdout", ("r", 0), ("x", 1), None, 4))
                # 3-byte VEX form, W=0
                for raw, op, a, b in (
                        ([0xC4, 0xE1, 0x79, 0x6E, 0xC8],
                         "vmovd", ("x", 1), ("r", 0)),
                        ([0xC4, 0xE1, 0x79, 0x7E, 0xC8],
                         "vmovdout", ("r", 0), ("x", 1))):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.size),
                                     (op, a, b, 5))
                # High registers: vmovd xmm9, r8d and
                # vmovd r8d, xmm9 (C4, VEX.R/VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x79, 0x6E, 0xC8])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovd", ("x", 9), ("r", 8)))
                row = dec(mod, [0xC4, 0x41, 0x79, 0x7E, 0xC8])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovdout", ("r", 8), ("x", 9)))
                # Memory forms: vmovd xmm1, [rax+16] and
                # vmovd [rax-16], xmm1 (disp8 unscaled)
                row = dec(mod, [0xC5, 0xF9, 0x6E, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.size),
                                 ("vmovd", ("x", 1), "m", 16, 5))
                row = dec(mod, [0xC5, 0xF9, 0x7E, 0x48, 0xF0])
                self.assertEqual((row.op, row.b, row.a[0], row.a[4],
                                  row.size),
                                 ("vmovdout", ("x", 1), "m", -16, 5))
                # L=1, pp=none/F3/F2, VEX.vvvv other than
                # 1111 (both directions, #UD on the CPU),
                # C4 W=1 (vmovq, separate variant), C4
                # L=1, m-mmmm 0F38/0F3A/none, legacy 66/F3
                # prefix or REX before VEX, and the
                # separate EVEX form are rejected.
                for raw in ([0xC5, 0xFD, 0x6E, 0xC8],
                            [0xC5, 0xFD, 0x7E, 0xC8],
                            [0xC5, 0xF8, 0x6E, 0xC8],
                            [0xC5, 0xFA, 0x6E, 0xC8],
                            [0xC5, 0xFB, 0x6E, 0xC8],
                            [0xC5, 0xF8, 0x7E, 0xC8],
                            [0xC5, 0xE9, 0x6E, 0xC8],
                            [0xC5, 0xE9, 0x7E, 0xC8],
                            [0xC4, 0xE1, 0xF9, 0x6E, 0xC8],
                            [0xC4, 0xE1, 0xF9, 0x7E, 0xC8],
                            [0xC4, 0xE1, 0x7D, 0x6E, 0xC8],
                            [0xC4, 0xE2, 0x79, 0x6E, 0xC8],
                            [0xC4, 0xE3, 0x79, 0x6E, 0xC8],
                            [0xC4, 0xE0, 0x79, 0x6E, 0xC8],
                            [0x66, 0xC5, 0xF9, 0x6E, 0xC8],
                            [0xF3, 0xC5, 0xF9, 0x6E, 0xC8],
                            [0x48, 0xC5, 0xF9, 0x6E, 0xC8],
                            [0x62, 0xF1, 0x7D, 0x08, 0x6E, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="load-gpr"):
                # Upper 96 bits zeroed over a dirty preset
                # dest; GPR upper bits are garbage and
                # ignored (native vector).
                m = run(mod, LOAD, {1: DIRTY},
                        {0: 0x1122334455667788})
                self.assertEqual(m.xmm[1], 0x55667788)
                self.assertEqual(m.regs[0], 0x1122334455667788)
            with self.subTest(mod=mod.__name__, op="store-gpr"):
                # Dest GPR zero-extended over an all-ones
                # preset; source upper garbage ignored
                # (native vector).
                src = pack32([0xDEADBEEF, 0xA5A5A5A5,
                              0xA5A5A5A5, 0xA5A5A5A5])
                m = run(mod, STORE, {1: src},
                        {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[0], 0x00000000DEADBEEF)
                self.assertEqual(m.xmm[1], src)
            with self.subTest(mod=mod.__name__, op="load-mem"):
                m = run(mod, [0xC5, 0xF9, 0x6E, 0x48, 0x10],
                        {1: DIRTY}, {0: 0x1000},
                        {0x1010: pack32([0x7F800001, 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF])})
                self.assertEqual(m.xmm[1], 0x7F800001)
            with self.subTest(mod=mod.__name__, op="store-mem"):
                # Only 4 bytes written; neighbouring bytes
                # keep their 0xFF sentinel (native vector).
                src = pack32([0x7F800001, 0xA5A5A5A5,
                              0xA5A5A5A5, 0xA5A5A5A5])
                m = run(mod, [0xC5, 0xF9, 0x7E, 0x48, 0xF0],
                        {1: src}, {0: 0x1000},
                        {0x0FF0: pack32([0xFFFFFFFF] * 4)})
                self.assertEqual(m.memory.bytes_at(0x0FF0, 16),
                                 bytes.fromhex("0100807f") + b"\xff" * 12)
                self.assertEqual(m.xmm[1], src)
            with self.subTest(mod=mod.__name__, op="high-load"):
                m = run(mod, [0xC4, 0x41, 0x79, 0x6E, 0xC8],
                        {9: DIRTY}, {8: 0xAABBCCDD12345678})
                self.assertEqual(m.xmm[9], 0x12345678)
            with self.subTest(mod=mod.__name__, op="high-store"):
                src = pack32([0x12345678, 0xA5A5A5A5,
                              0xA5A5A5A5, 0xA5A5A5A5])
                m = run(mod, [0xC4, 0x41, 0x79, 0x7E, 0xC8],
                        {9: src}, {8: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[8], 0x0000000012345678)
            with self.subTest(mod=mod.__name__, op="c4-load"):
                m = run(mod, [0xC4, 0xE1, 0x79, 0x6E, 0xC8],
                        {1: DIRTY}, {0: 0xFFFFFFFFDEADBEEF})
                self.assertEqual(m.xmm[1], 0xDEADBEEF)


if __name__ == "__main__":
    unittest.main()

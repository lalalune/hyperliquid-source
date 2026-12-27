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


# vmovupd xmm1, xmm3 (EVEX.128 load) and
# vmovupd xmm3, xmm1 (EVEX.128 store, reg field is source)
LOAD = [0x62, 0xF1, 0xFD, 0x08, 0x10, 0xCB]
STORE = [0x62, 0xF1, 0xFD, 0x08, 0x11, 0xCB]
# vmovupd xmm1, [rcx] / [rcx], xmm1 and the [rcx+16]
# forms (disp8 scaled by 16, disp8=1)
LOADMEM = [0x62, 0xF1, 0xFD, 0x08, 0x10, 0x09]
STOREMEM = [0x62, 0xF1, 0xFD, 0x08, 0x11, 0x09]
LOADMEM16 = [0x62, 0xF1, 0xFD, 0x08, 0x10, 0x49, 0x01]
STOREMEM16 = [0x62, 0xF1, 0xFD, 0x08, 0x11, 0x49, 0x01]
# vmovupd xmm11, xmm10 (load) and xmm10, xmm11 (store)
HIGHLOAD = [0x62, 0x51, 0xFD, 0x08, 0x10, 0xDA]
HIGHSTORE = [0x62, 0x51, 0xFD, 0x08, 0x11, 0xDA]
# vmovupd xmm1, [rcx+rax*2+32] and the store form
# (SIB, disp8=2 scaled by 16)
SIBLOAD = [0x62, 0xF1, 0xFD, 0x08, 0x10, 0x4C, 0x41, 0x02]
SIBSTORE = [0x62, 0xF1, 0xFD, 0x08, 0x11, 0x4C, 0x41, 0x02]

# Native vectors (byte patterns copied unchanged)
A = int.from_bytes(bytes(range(0x10, 0x20)), "little")
B = int.from_bytes(bytes(range(0x20, 0x30)), "little")
C = int.from_bytes(bytes(range(0x30, 0x40)), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.size),
                    ("vmovupd", ("x", 1), ("x", 3), 0, 6))
                row = dec(mod, STORE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.size),
                    ("vmovupd", ("x", 3), ("x", 1), 1, 6))
                row = dec(mod, LOADMEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 0))
                row = dec(mod, STOREMEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, None, 1, 0, False), ("x", 1), 1))
                row = dec(mod, LOADMEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, STOREMEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, HIGHLOAD)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, HIGHSTORE)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, SIBLOAD)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, 0, 2, 32, False), 8))
                row = dec(mod, SIBSTORE)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, 0, 2, 32, False), 8))
                # L'L=01/10/11 (ymm/zmm forms), writemask
                # aaa=1, z with aaa=0, EVEX.b (register and
                # memory, load and store), EVEX.vvvv other
                # than 1111, EVEX.V'=0, W=0, pp none/F3/F2
                # (opcode 10/11 with another pp is a
                # different instruction, pp=F2 is vmovsd),
                # m-mmmm none/0F38/0F3A (likewise a
                # different instruction or invalid), other
                # opcode, EVEX.R'=0 (reg xmm16-31),
                # EVEX.X=0 with register r/m (r/m xmm16-31,
                # load source and store destination),
                # legacy prefix or REX before EVEX, and
                # the VEX form
                for raw in ([0x62, 0xF1, 0xFD, 0x28, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x48, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x68, 0x11, 0x09],
                            [0x62, 0xF1, 0xFD, 0x09, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x09, 0x11, 0x09],
                            [0x62, 0xF1, 0xFD, 0x88, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x18, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x18, 0x10, 0x09],
                            [0x62, 0xF1, 0xFD, 0x18, 0x11, 0x09],
                            [0x62, 0xF1, 0xFD, 0x18, 0x11, 0xCB],
                            [0x62, 0xF1, 0xF5, 0x08, 0x10, 0xCB],
                            [0x62, 0xF1, 0xF5, 0x08, 0x11, 0x09],
                            [0x62, 0xF1, 0xFD, 0x00, 0x10, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x10, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x11, 0x09],
                            [0x62, 0xF1, 0xFC, 0x08, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x08, 0x11, 0x09],
                            [0x62, 0xF1, 0xFE, 0x08, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x08, 0x10, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x08, 0x10, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x10, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x08, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x08, 0x12, 0xCB],
                            [0x62, 0xE1, 0xFD, 0x08, 0x10, 0xCB],
                            [0x62, 0xE1, 0xFD, 0x08, 0x11, 0x09],
                            [0x62, 0xB1, 0xFD, 0x08, 0x10, 0xCB],
                            [0x62, 0xB1, 0xFD, 0x08, 0x11, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFD, 0x08, 0x10, 0xCB],
                            [0xF3, 0x62, 0xF1, 0xFD, 0x08, 0x11, 0x09],
                            [0x48, 0x62, 0xF1, 0xFD, 0x08, 0x10, 0xCB],
                            [0xC5, 0xF9, 0x10, 0xCB],
                            [0xC5, 0xF9, 0x11, 0x09]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, LOAD, {1: A, 3: B})
                self.assertEqual((m.xmm[1], m.xmm[3]), (B, B))
                m = run(mod, STORE, {1: A, 3: B})
                self.assertEqual((m.xmm[1], m.xmm[3]), (A, A))
                # aliasing: load and store xmm1, xmm1
                m = run(mod, [0x62, 0xF1, 0xFD, 0x08, 0x10, 0xC9],
                        {1: A})
                self.assertEqual(m.xmm[1], A)
                m = run(mod, [0x62, 0xF1, 0xFD, 0x08, 0x11, 0xC9],
                        {1: A})
                self.assertEqual(m.xmm[1], A)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, LOADMEM, {1: A}, {1: 0x1000},
                        {0x1000: B})
                self.assertEqual(m.xmm[1], B)
                m = run(mod, STOREMEM, {1: A}, {1: 0x1000},
                        {0x1000: B, 0x1010: C})
                self.assertEqual(m.memory.read(0x1000, 16), A)
                self.assertEqual(m.memory.read(0x1010, 16), C)
                m = run(mod, LOADMEM16, {1: A}, {1: 0x1000},
                        {0x1000: B, 0x1010: C})
                self.assertEqual(m.xmm[1], C)
                m = run(mod, STOREMEM16, {1: A}, {1: 0x1000},
                        {0x1000: B, 0x1010: C})
                self.assertEqual(m.memory.read(0x1000, 16), B)
                self.assertEqual(m.memory.read(0x1010, 16), A)
            with self.subTest(mod=mod.__name__, op="high-and-sib"):
                m = run(mod, HIGHLOAD, {11: A, 10: B})
                self.assertEqual((m.xmm[11], m.xmm[10]), (B, B))
                m = run(mod, HIGHSTORE, {11: A, 10: B})
                self.assertEqual((m.xmm[11], m.xmm[10]), (A, A))
                # [rcx+rax*2+32] with rcx=0x1000, rax=8
                m = run(mod, SIBLOAD, {1: A}, {1: 0x1000, 0: 8},
                        {0x1030: C})
                self.assertEqual(m.xmm[1], C)
                m = run(mod, SIBSTORE, {1: A}, {1: 0x1000, 0: 8},
                        {0x1030: C, 0x1040: B})
                self.assertEqual(m.memory.read(0x1030, 16), A)
                self.assertEqual(m.memory.read(0x1040, 16), B)


if __name__ == "__main__":
    unittest.main()


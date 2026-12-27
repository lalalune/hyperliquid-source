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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpsllw/vpsrlw/vpsraw xmm1{k3}, xmm2, xmm3 (+{z} sllw)
CASES = {"vpsllw": [0x62, 0xF1, 0x6D, 0x0B, 0xF1, 0xCB],
         "vpsllwz": [0x62, 0xF1, 0x6D, 0x8B, 0xF1, 0xCB],
         "vpsrlw": [0x62, 0xF1, 0x6D, 0x0B, 0xD1, 0xCB],
         "vpsraw": [0x62, 0xF1, 0x6D, 0x0B, 0xE1, 0xCB]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA000, 0xA111, 0xA222, 0xA333,
             0xA444, 0xA555, 0xA666, 0xA777])
S1 = packw([0x8001, 0x4002, 0xFF00, 0x00FF,
            0x1234, 0x8000, 0x7FFF, 0x0001])
MASK = 0x5A


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                # W=1 ignored natively: same decode
                for opc, op in ((0xF1, "vpsllw"), (0xD1, "vpsrlw"),
                                (0xE1, "vpsraw")):
                    row = dec(mod, [0x62, 0xF1, 0xED, 0x0B, opc, 0xCB])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3),
                                      2 | (3 << 8)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF1, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsllw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE1, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsraw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256/512-bit, broadcast,
                # V' cleared (source1 xmm18), wrong pp
                # (none/F3/F2), U=0, wrong mm (0F38/0F3A/
                # none), wrong opcode (incl imm8 shift
                # 0x71), dest above xmm15, count above
                # xmm15.
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xD1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x71, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xF1, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xF1, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old a000..a777, source1
            # 8001 4002 ff00 00ff 1234 8000 7fff 0001,
            # mask 0x5a unless noted.
            cases = [
                ("sllw-c3", CASES["vpsllw"], 3, MASK,
                 [0xA000, 0x0010, 0xA222, 0x07F8, 0x91A0, 0xA555, 0xFFF8, 0xA777]),
                ("sllw-c3-z", CASES["vpsllwz"], 3, MASK,
                 [0, 0x0010, 0, 0x07F8, 0x91A0, 0, 0xFFF8, 0]),
                ("srlw-c3", CASES["vpsrlw"], 3, MASK,
                 [0xA000, 0x0800, 0xA222, 0x001F, 0x0246, 0xA555, 0x0FFF, 0xA777]),
                ("sraw-c3-full", CASES["vpsraw"], 3, 0xFF,
                 [0xF000, 0x0800, 0xFFE0, 0x001F, 0x0246, 0xF000, 0x0FFF, 0]),
                ("srlw-c3-full", CASES["vpsrlw"], 3, 0xFF,
                 [0x1000, 0x0800, 0x1FE0, 0x001F, 0x0246, 0x1000, 0x0FFF, 0]),
                ("sllw-c16", CASES["vpsllw"], 16, 0xFF, [0] * 8),
                ("sllw-c100", CASES["vpsllw"], 100, 0xFF, [0] * 8),
                ("srlw-c16", CASES["vpsrlw"], 16, 0xFF, [0] * 8),
                ("sraw-c16", CASES["vpsraw"], 16, 0xFF,
                 [0xFFFF, 0, 0xFFFF, 0, 0, 0xFFFF, 0, 0]),
                ("sraw-c15", CASES["vpsraw"], 15, 0xFF,
                 [0xFFFF, 0, 0xFFFF, 0, 0, 0xFFFF, 0, 0]),
                ("sllw-c0", CASES["vpsllw"], 0, 0xFF,
                 [0x8001, 0x4002, 0xFF00, 0x00FF, 0x1234, 0x8000, 0x7FFF, 1]),
                ("sllw-mask0", CASES["vpsllw"], 3, 0,
                 [0xA000, 0xA111, 0xA222, 0xA333, 0xA444, 0xA555, 0xA666, 0xA777]),
                ("sllw-mask0-z", CASES["vpsllwz"], 3, 0, [0] * 8),
                # count is low 64 bits: 3 + 2^32 exceeds
                # 15 (zero), high 64 bits ignored.
                ("sllw-c3-plus-2-32", CASES["vpsllw"], 3 + (1 << 32), 0xFF, [0] * 8),
                ("sllw-c3-hi64", CASES["vpsllw"], 3 | (0xFFFFFFFFFFFFFFFF << 64), 0xFF,
                 [0x0008, 0x0010, 0xF800, 0x07F8, 0x91A0, 0, 0xFFF8, 0x0008]),
                ("sllw-w1", [0x62, 0xF1, 0xED, 0x0B, 0xF1, 0xCB], 3, MASK,
                 [0xA000, 0x0010, 0xA222, 0x07F8, 0x91A0, 0xA555, 0xFFF8, 0xA777]),
            ]
            for name, raw, count, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: count}, k={3: mask})
                    self.assertEqual(m.xmm[1], packw(expect))
            with self.subTest(mod=mod.__name__, op="mem-count-k7z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF1, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: 3}, k={7: MASK})
                self.assertEqual(m.xmm[1], packw(
                    [0, 0x0010, 0, 0x07F8, 0x91A0, 0, 0xFFF8, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp-sraw"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE1, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: 16}, k={1: 0xFF})
                self.assertEqual(m.xmm[1], packw(
                    [0xFFFF, 0, 0xFFFF, 0, 0, 0xFFFF, 0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                # dest=xmm2=source1, count xmm3=3
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF1, 0xD3],
                        {2: S1, 3: 3}, k={3: MASK})
                self.assertEqual(m.xmm[2], packw(
                    [0x8001, 0x0010, 0xFF00, 0x07F8, 0x91A0, 0x8000, 0xFFF8, 1]))
            with self.subTest(mod=mod.__name__, op="alias-count"):
                # dest=xmm3=count reg (count 3), source1 xmm2
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF1, 0xDB],
                        {2: S1, 3: 3}, k={3: MASK})
                self.assertEqual(m.xmm[3], packw(
                    [3, 0x0010, 0, 0x07F8, 0x91A0, 0, 0xFFF8, 0]))


if __name__ == "__main__":
    unittest.main()

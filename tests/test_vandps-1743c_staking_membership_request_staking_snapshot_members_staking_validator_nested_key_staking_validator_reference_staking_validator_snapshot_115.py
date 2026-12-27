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


# vandps/vandpd/vandnps/vorpd/vxorps xmm1{k3}, xmm2, xmm3 (+{z} vandpd)
CASES = {"vandps": [0x62, 0xF1, 0x6C, 0x0B, 0x54, 0xCB],
         "vandpd": [0x62, 0xF1, 0xED, 0x0B, 0x54, 0xCB],
         "vandpdz": [0x62, 0xF1, 0xED, 0x8B, 0x54, 0xCB],
         "vandnps": [0x62, 0xF1, 0x6C, 0x0B, 0x55, 0xCB],
         "vandnpd": [0x62, 0xF1, 0xED, 0x0B, 0x55, 0xCB],
         "vorps": [0x62, 0xF1, 0x6C, 0x0B, 0x56, 0xCB],
         "vorpd": [0x62, 0xF1, 0xED, 0x0B, 0x56, 0xCB],
         "vxorps": [0x62, 0xF1, 0x6C, 0x0B, 0x57, 0xCB],
         "vxorpd": [0x62, 0xF1, 0xED, 0x0B, 0x57, 0xCB]}


def pack32(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


def pack64(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD32 = [0xA1111111] * 4
S1 = pack32([0xFF00FF00, 0x0F0F0F0F, 0x12345678, 0xAAAAAAAA])
S2 = pack32([0x0FF00FF0, 0xF0F0F0F0, 0x87654321, 0x55555555])
OLD = pack32(OLD32)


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
                row = dec(mod, [0x62, 0xF1, 0xED, 0x8F, 0x57, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vxorpd", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6C, 0x09, 0x55, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vandnps", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256/512-bit, broadcast,
                # V' cleared (source1 xmm18), wrong pp
                # (F2/F3), W/pp mismatch (W1+pp00 and
                # W0+pp66, both #UD natively), U=0,
                # wrong mm (0F38/0F3A/none), wrong
                # opcode (53, 58 vaddps, 5c), dest
                # above xmm15, source2 above xmm15.
                for raw in ([0x62, 0xF1, 0x6C, 0x08, 0x54, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x2B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x4B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x1B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x03, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x68, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF3, 0x6C, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF0, 0x6C, 0x0B, 0x54, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x53, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x58, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x5C, 0xCB],
                            [0x62, 0xE1, 0x6C, 0x0B, 0x54, 0xCB],
                            [0x62, 0xB1, 0x6C, 0x0B, 0x54, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: source1 dwords
            # ff00ff00 0f0f0f0f 12345678 aaaaaaaa,
            # source2 0ff00ff0 f0f0f0f0 87654321
            # 55555555, old a1111111 x4.
            cases = [
                ("andps-maskA", CASES["vandps"], 0xA,
                 pack32([0xA1111111, 0, 0xA1111111, 0])),
                ("andnps-maskA", CASES["vandnps"], 0xA,
                 pack32([0xA1111111, 0xF0F0F0F0,
                         0xA1111111, 0x55555555])),
                ("orps-mask5", CASES["vorps"], 0x5,
                 pack32([0xFFF0FFF0, 0xA1111111,
                         0x97755779, 0xA1111111])),
                ("xorps-full", CASES["vxorps"], 0xF,
                 pack32([0xF0F0F0F0, 0xFFFFFFFF,
                         0x95511559, 0xFFFFFFFF])),
                ("andps-full", CASES["vandps"], 0xF,
                 pack32([0x0F000F00, 0, 0x02244220, 0])),
                ("andnps-full", CASES["vandnps"], 0xF,
                 pack32([0x00F000F0, 0xF0F0F0F0,
                         0x85410101, 0x55555555])),
                ("orps-full", CASES["vorps"], 0xF,
                 pack32([0xFFF0FFF0, 0xFFFFFFFF,
                         0x97755779, 0xFFFFFFFF])),
                ("andps-mask0", CASES["vandps"], 0, OLD),
                ("andpd-mask2", CASES["vandpd"], 0x2,
                 pack64([0xA1111111A1111111,
                         0x0000000002244220])),
                ("andnpd-full", CASES["vandnpd"], 0x3,
                 pack64([0xF0F0F0F000F000F0,
                         0x5555555585410101])),
                ("orpd-mask1", CASES["vorpd"], 0x1,
                 pack64([0xFFFFFFFF_FFF0FFF0,
                         0xA1111111A1111111])),
                ("xorpd-full", CASES["vxorpd"], 0x3,
                 pack64([0xFFFFFFFFF0F0F0F0,
                         0xFFFFFFFF95511559])),
                ("andpd-maskA-as-2", CASES["vandpd"], 0xA,
                 pack64([0xA1111111A1111111,
                         0x0000000002244220])),
            ]
            for name, raw, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: S2}, k={3: mask})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="andpd-z-mask2"):
                m = run(mod, CASES["vandpdz"], {1: OLD, 2: S1, 3: S2},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1],
                                 pack64([0, 0x0000000002244220]))
            with self.subTest(mod=mod.__name__, op="mem-xorpd-k7z"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x8F, 0x57, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2},
                        k={7: 0x2})
                self.assertEqual(m.xmm[1],
                                 pack64([0, 0xFFFFFFFF95511559]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp-andnps"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x09, 0x55, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack32([0x00F000F0, 0xF0F0F0F0,
                                         0x85410101, 0x55555555]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x0B, 0x57, 0xD3],
                        {2: S1, 3: S2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack32([0xF0F0F0F0, 0x0F0F0F0F,
                                         0x95511559, 0xAAAAAAAA]))
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x0B, 0x54, 0xDB],
                        {2: S1, 3: S2}, k={3: 0xA})
                self.assertEqual(m.xmm[3],
                                 pack32([0x0FF00FF0, 0,
                                         0x87654321, 0]))


if __name__ == "__main__":
    unittest.main()

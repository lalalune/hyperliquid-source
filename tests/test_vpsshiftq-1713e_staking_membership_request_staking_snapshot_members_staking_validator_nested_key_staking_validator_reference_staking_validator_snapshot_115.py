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


# vpsllq/vpsrlq xmm1{k3}, xmm2, xmm3 (+{z} sllq)
CASES = {"vpsllq": [0x62, 0xF1, 0xED, 0x0B, 0xF3, 0xCB],
         "vpsllqz": [0x62, 0xF1, 0xED, 0x8B, 0xF3, 0xCB],
         "vpsrlq": [0x62, 0xF1, 0xED, 0x0B, 0xD3, 0xCB]}


def packq(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD = packq([0xA000000000000000, 0xA111111111111111])
S1 = packq([0x8000000000000001, 0x0000000000000001])
MASK = 0x2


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
                row = dec(mod, [0x62, 0xF1, 0xED, 0x8F, 0xF3, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsllq", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0xED, 0x09, 0xD3, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrlq", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256/512-bit, broadcast,
                # V' cleared (source1 xmm18), wrong pp
                # (none/F3/F2), U=0, wrong mm (0F38/0F3A/
                # none), wrong opcode (incl imm8 shift
                # 0x73), W=0 dword forms F3/D3, vpsraq
                # E3, dest above xmm15, count above
                # xmm15.
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0xD3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x2B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x73, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xD3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xE3, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0B, 0xF3, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old a000.. a111..,
            # source1 8000000000000001 1,
            # mask 0x2 unless noted.
            cases = [
                ("sllq-c3", CASES["vpsllq"], 3, MASK,
                 [0xA000000000000000, 8]),
                ("sllq-c3-z", CASES["vpsllqz"], 3, MASK,
                 [0, 8]),
                ("srlq-c3", CASES["vpsrlq"], 3, MASK,
                 [0xA000000000000000, 0]),
                ("sllq-c3-full", CASES["vpsllq"], 3, 0x3,
                 [8, 8]),
                ("srlq-c3-full", CASES["vpsrlq"], 3, 0x3,
                 [0x1000000000000000, 0]),
                ("sllq-c63", CASES["vpsllq"], 63, 0x3,
                 [0x8000000000000000, 0x8000000000000000]),
                ("srlq-c63", CASES["vpsrlq"], 63, 0x3,
                 [1, 0]),
                ("sllq-c64", CASES["vpsllq"], 64, 0x3, [0, 0]),
                ("sllq-c100", CASES["vpsllq"], 100, 0x3, [0, 0]),
                ("srlq-c64", CASES["vpsrlq"], 64, 0x3, [0, 0]),
                ("sllq-c0", CASES["vpsllq"], 0, 0x3,
                 [0x8000000000000001, 1]),
                ("sllq-mask0", CASES["vpsllq"], 3, 0,
                 [0xA000000000000000, 0xA111111111111111]),
                ("sllq-mask0-z", CASES["vpsllqz"], 3, 0, [0, 0]),
                ("sllq-c3-plus-2-32", CASES["vpsllq"],
                 3 + (1 << 32), 0x3, [0, 0]),
                ("sllq-c3-hi64", CASES["vpsllq"],
                 3 | (0xFFFFFFFFFFFFFFFF << 64), 0x3, [8, 8]),
                ("sllq-mask-ffff", CASES["vpsllq"], 3, 0xFFFF,
                 [8, 8]),
            ]
            for name, raw, count, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: count}, k={3: mask})
                    self.assertEqual(m.xmm[1], packq(expect))
            with self.subTest(mod=mod.__name__, op="mem-count-k7z"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x8F, 0xF3, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: 3}, k={7: MASK})
                self.assertEqual(m.xmm[1], packq([0, 8]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp-srlq"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x09, 0xD3, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: 64}, k={1: 0x3})
                self.assertEqual(m.xmm[1], packq([0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x0B, 0xF3, 0xD3],
                        {2: S1, 3: 3}, k={3: MASK})
                self.assertEqual(m.xmm[2], packq(
                    [0x8000000000000001, 8]))
            with self.subTest(mod=mod.__name__, op="alias-count"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x0B, 0xF3, 0xDB],
                        {2: S1, 3: 3}, k={3: MASK})
                self.assertEqual(m.xmm[3], packq([3, 8]))


if __name__ == "__main__":
    unittest.main()

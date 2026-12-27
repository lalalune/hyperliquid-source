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


# vpbroadcastb/w/d/q xmm1{k2}, xmm3 (masked)
CASES = {"vpbroadcastb": [0x62, 0xF2, 0x7D, 0x0A, 0x78, 0xCB],
         "vpbroadcastw": [0x62, 0xF2, 0x7D, 0x0A, 0x79, 0xCB],
         "vpbroadcastd": [0x62, 0xF2, 0x7D, 0x0A, 0x58, 0xCB],
         "vpbroadcastq": [0x62, 0xF2, 0xFD, 0x0A, 0x59, 0xCB]}
ONES = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                # Zeroing form: z in cc bit 16.
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x78, 0xCB])
                self.assertEqual(row.cc, 2 | (1 << 16))
                # Memory sources, disp8 scaled by
                # the element size: [rax+8] for all.
                for raw, name in (
                        ([0x62, 0xF2, 0x7D, 0x0A, 0x78, 0x48, 0x08],
                         "vpbroadcastb"),
                        ([0x62, 0xF2, 0x7D, 0x0A, 0x79, 0x48, 0x04],
                         "vpbroadcastw"),
                        ([0x62, 0xF2, 0x7D, 0x0A, 0x58, 0x48, 0x02],
                         "vpbroadcastd"),
                        ([0x62, 0xF2, 0xFD, 0x0A, 0x59, 0x48, 0x01],
                         "vpbroadcastq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.b[0], row.b[4]),
                                     (name, "m", 8))
                # xmm9{k7}{z}, byte [r15+8].
                row = dec(mod, [0x62, 0x52, 0x7D, 0x8F, 0x78, 0x4F, 0x08])
                self.assertEqual((row.a, row.b[1], row.b[4], row.cc),
                                 (("x", 9), 15, 8, 7 | (1 << 16)))
                # aaa=0 (unmasked, out of scope),
                # 256-bit, broadcast bit, V'
                # cleared, wrong pp, vvvv!=1111,
                # wrong mm, W=1 on 78, W=0 on 59
                # (vbroadcasti32x2), dest above
                # xmm15 (R' cleared), source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x78, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x78, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x78, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x02, 0x78, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x78, 0xCB],
                            [0x62, 0xF2, 0x75, 0x0A, 0x78, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x78, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x78, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x59, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x78, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x78, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/VL vectors, dest
            # xmm1 all-ones unless noted.
            with self.subTest(mod=mod.__name__, op="b-merge"):
                m = run(mod, CASES["vpbroadcastb"],
                        {1: ONES, 3: 0xAABBCCDDEEFF00DD}, k={2: 0x5A3C})
                self.assertEqual(
                    m.xmm[1],
                    0xFFDDFFDDDDFFDDFF_FFFFDDDDDDDDFFFF)
            with self.subTest(mod=mod.__name__, op="b-zero"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x78, 0xCB],
                        {1: ONES, 3: 0xDD}, k={2: 0x5A3C})
                self.assertEqual(
                    m.xmm[1],
                    0x00DD00DDDD00DD00_0000DDDDDDDD0000)
            with self.subTest(mod=mod.__name__, op="w-merge"):
                m = run(mod, CASES["vpbroadcastw"],
                        {1: ONES, 3: 0xAABBCCDD}, k={2: 0x3C})
                self.assertEqual(
                    m.xmm[1],
                    0xFFFFFFFFCCDDCCDD_CCDDCCDDFFFFFFFF)
            with self.subTest(mod=mod.__name__, op="d-merge"):
                m = run(mod, CASES["vpbroadcastd"],
                        {1: ONES, 3: 0x11223344AABBCCDD}, k={2: 0x5})
                self.assertEqual(
                    m.xmm[1],
                    0xFFFFFFFFAABBCCDD_FFFFFFFFAABBCCDD)
            with self.subTest(mod=mod.__name__, op="q-merge-zero"):
                m = run(mod, CASES["vpbroadcastq"],
                        {1: ONES, 3: 0x1122334455667788}, k={2: 0x2})
                self.assertEqual(m.xmm[1],
                                 0x1122334455667788_FFFFFFFFFFFFFFFF)
                m = run(mod, [0x62, 0xF2, 0xFD, 0x8A, 0x59, 0xCB],
                        {1: ONES, 3: 0x1122334455667788}, k={2: 0x2})
                self.assertEqual(m.xmm[1], 0x1122334455667788 << 64)
            with self.subTest(mod=mod.__name__, op="mem"):
                mem = {0x1000: 0x1122334455667788}
                for raw, mask, want in (
                        ([0x62, 0xF2, 0x7D, 0x0A, 0x78, 0x08], 0xFFFF,
                         0x8888888888888888_8888888888888888),
                        ([0x62, 0xF2, 0x7D, 0x0A, 0x79, 0x08], 0xFF,
                         0x7788778877887788_7788778877887788),
                        ([0x62, 0xF2, 0x7D, 0x0A, 0x58, 0x08], 0xF,
                         0x5566778855667788_5566778855667788),
                        ([0x62, 0xF2, 0xFD, 0x0A, 0x59, 0x08], 0x3,
                         0x1122334455667788_1122334455667788)):
                    m = run(mod, raw, {1: ONES}, {0: 0x1000}, mem,
                            k={2: mask})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="alias-mask0"):
                # Dest aliases source: low byte
                # 0xDD broadcast to masked lanes.
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0A, 0x78, 0xC9],
                        {1: 0x1111111111111111_11111111111111DD},
                        k={2: 0x00FF})
                self.assertEqual(m.xmm[1],
                                 0x1111111111111111_DDDDDDDDDDDDDDDD)
                m = run(mod, CASES["vpbroadcastb"],
                        {1: ONES, 3: 0xDD}, k={2: 0})
                self.assertEqual(m.xmm[1], ONES)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x78, 0xCB],
                        {1: ONES, 3: 0xDD}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()

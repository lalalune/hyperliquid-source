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


# Masked forms (native encodings):
# vpternlogd xmm1{k2}, xmm2, xmm3, 0x96
# vpternlogd xmm1{k2}{z}, xmm2, xmm3, 0x96
# vpternlogq xmm4{k5}{z}, xmm2, [rcx+16], 0xca
# vpternlogq xmm4{k5}, xmm2, [rcx+16], 0xca
CASES = {"d_merge": [0x62, 0xF3, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
         "d_zero": [0x62, 0xF3, 0x6D, 0x8A, 0x25, 0xCB, 0x96],
         "q_zero": [0x62, 0xF3, 0xED, 0x8D, 0x25, 0x61, 0x01, 0xCA],
         "q_merge": [0x62, 0xF3, 0xED, 0x0D, 0x25, 0x61, 0x01, 0xCA]}
DST = int.from_bytes(bytes.fromhex(
    "0123456789abcdef1032547698badcfe"), "little")
S1 = 0x0F0F0F0F0F0F0F0FF0F0F0F0F0F0F0F0
S2 = 0x3333333333333333CCCCCCCCCCCCCCCC
MEM = 0xAAAAAAAAAAAAAAAA5555555555555555


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASES["d_merge"])
                self.assertEqual((row.op, row.size, row.a, row.b, row.cc),
                                 ("vpternlogd", 7, ("x", 1), ("x", 3),
                                  2 | (2 << 8) | (0x96 << 16)))
                row = dec(mod, CASES["d_zero"])
                self.assertEqual(row.cc, 2 | (2 << 8) | (1 << 11)
                                 | (0x96 << 16))
                row = dec(mod, CASES["q_zero"])
                self.assertEqual((row.op, row.size, row.a, row.cc),
                                 ("vpternlogq", 8, ("x", 4),
                                  2 | (5 << 8) | (1 << 11)
                                  | (0xCA << 16)))
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                # aaa=0 (unmasked, separate form),
                # 256-bit, broadcast, V' cleared,
                # wrong pp (F3), U=0, wrong mm,
                # dest above xmm15 (R cleared,
                # R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x2A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x02, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x69, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0x73, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors.
            with self.subTest(mod=mod.__name__, op="d_merge"):
                m = run(mod, CASES["d_merge"],
                        {1: DST, 2: S1, 3: S2}, k={2: 0xA})
                self.assertEqual(m.xmm[1],
                                 0xC2E086A476543210D3F197B567452301)
            with self.subTest(mod=mod.__name__, op="d_zero"):
                m = run(mod, CASES["d_zero"],
                        {1: DST, 2: S1, 3: S2}, k={2: 0xA})
                self.assertEqual(m.xmm[1],
                                 0xC2E086A400000000D3F197B500000000)
            with self.subTest(mod=mod.__name__, op="q_zero_mem"):
                m = run(mod, CASES["q_zero"], {4: DST, 2: S1},
                        {1: 0x1000}, {0x1010: MEM}, k={5: 0x2})
                self.assertEqual(m.xmm[4],
                                 0x0E2E0A2A8EAE8AAA0000000000000000)
            with self.subTest(mod=mod.__name__, op="q_merge_mem"):
                m = run(mod, CASES["q_merge"], {4: DST, 2: S1},
                        {1: 0x1000}, {0x1010: MEM}, k={5: 0x1})
                self.assertEqual(m.xmm[4],
                                 0xFEDCBA9876543210F0D0F4D470507454)
            with self.subTest(mod=mod.__name__, op="imm80_and3"):
                # imm8 0x80 is dest & src1 & src2.
                m = run(mod, [0x62, 0xF3, 0x6D, 0x09, 0x25, 0xCB, 0x80],
                        {1: DST, 2: S1, 3: S2}, k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 0x0200020002000200C0C0808040400000)
            with self.subTest(mod=mod.__name__, op="mask_zero_merge"):
                m = run(mod, CASES["d_merge"],
                        {1: DST, 2: S1, 3: S2}, k={2: 0})
                self.assertEqual(m.xmm[1], DST)


if __name__ == "__main__":
    unittest.main()

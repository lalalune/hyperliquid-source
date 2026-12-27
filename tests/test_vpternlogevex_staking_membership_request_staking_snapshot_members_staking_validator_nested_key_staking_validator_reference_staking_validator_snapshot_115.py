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


# dest/src1 xmm1 = ff00ff00.., src2 xmm2 = ffff0000..,
# src3 xmm3 = ffffff00..; native-verified vectors.
CASES = {
    "vpternlogd": ([0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                   0x96, "ff000000000000000000000000000000"),
    "vpternlogq": ([0x62, 0xF3, 0xED, 0x08, 0x25, 0xCB, 0xE8],
                   0xE8, "ffffff00000000000000000000000000")}
SRC1 = bytes([0xFF, 0, 0xFF, 0] + [0] * 12)
SRC2 = bytes([0xFF, 0xFF, 0, 0] + [0] * 12)
SRC3 = bytes([0xFF, 0xFF, 0xFF, 0] + [0] * 12)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, (raw, imm8, expected) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc,
                                      row.target),
                                     (("x", 1), ("x", 3), 2, imm8))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25,
                                0x48, 0x01, 0x96])
                self.assertEqual((row.b[0], row.b[4], row.cc,
                                  row.target),
                                 ("m", 16, 2, 0x96))
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x28, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x18, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6C, 0x08, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        src1 = int.from_bytes(SRC1, "little")
        src2 = int.from_bytes(SRC2, "little")
        src3 = int.from_bytes(SRC3, "little")
        for mod in MODS:
            for op, (raw, imm8, expected) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw, {1: src1, 2: src2, 3: src3})
                    self.assertEqual(
                        m.xmm[1].to_bytes(16, "little").hex(),
                        expected)
            with self.subTest(mod=mod.__name__, op="imm08"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25,
                              0xCB, 0x08],
                        {1: src1, 2: src2, 3: src3})
                self.assertEqual(m.xmm[1].to_bytes(16, "little").hex(),
                                 "00ff0000000000000000000000000000")
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25,
                              0x48, 0x01, 0x96],
                        {1: src1, 2: src2}, {0: 0x1000},
                        {0x1010: src3})
                self.assertEqual(m.xmm[1].to_bytes(16, "little").hex(),
                                 CASES["vpternlogd"][2])


if __name__ == "__main__":
    unittest.main()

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


# dest xmm1 = indices, vvvv xmm2 = src1 (00..0f),
# r/m xmm3 = src2 (a0..af); native-verified vectors.
CASES = {
    "vpermi2b": ([0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
                 bytes([0, 1, 15, 16, 17, 31, 32, 255,
                        8, 24, 7, 23, 2, 18, 9, 25]),
                 "00010fa0a1af00af08a807a702a209a9"),
    "vpermi2w": ([0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB],
                 bytes([0, 0, 1, 0, 7, 0, 8, 0,
                        9, 0, 15, 0, 16, 0, 255, 0]),
                 "000102030e0fa0a1a2a3aeaf0001aeaf"),
    "vpermi2d": ([0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB],
                 (0).to_bytes(4, "little")
                 + (5).to_bytes(4, "little")
                 + (7).to_bytes(4, "little")
                 + (6).to_bytes(4, "little"),
                 "00010203a4a5a6a7acadaeafa8a9aaab"),
    "vpermi2q": ([0x62, 0xF2, 0xED, 0x08, 0x76, 0xCB],
                 (1).to_bytes(8, "little")
                 + (3).to_bytes(8, "little"),
                 "08090a0b0c0d0e0fa8a9aaabacadaeaf"),
    "vpermi2ps": ([0x62, 0xF2, 0x6D, 0x08, 0x77, 0xCB],
                  (0).to_bytes(4, "little")
                  + (5).to_bytes(4, "little")
                  + (7).to_bytes(4, "little")
                  + (6).to_bytes(4, "little"),
                  "00010203a4a5a6a7acadaeafa8a9aaab"),
    "vpermi2pd": ([0x62, 0xF2, 0xED, 0x08, 0x77, 0xCB],
                  (1).to_bytes(8, "little")
                  + (3).to_bytes(8, "little"),
                  "08090a0b0c0d0e0fa8a9aaabacadaeaf")}
SRC1 = bytes(range(16))
SRC2 = bytes(0xA0 + i for i in range(16))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, (raw, idx, expected) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x76, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x76, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        src1 = int.from_bytes(SRC1, "little")
        src2 = int.from_bytes(SRC2, "little")
        for mod in MODS:
            for op, (raw, idx, expected) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw,
                            {1: int.from_bytes(idx, "little"),
                             2: src1, 3: src2})
                    self.assertEqual(
                        m.xmm[1].to_bytes(16, "little").hex(),
                        expected)
            with self.subTest(mod=mod.__name__, op="mem"):
                idx = CASES["vpermi2d"][1]
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x48, 0x01],
                        {1: int.from_bytes(idx, "little"), 2: src1},
                        {0: 0x1000}, {0x1010: src2})
                self.assertEqual(m.xmm[1].to_bytes(16, "little").hex(),
                                 CASES["vpermi2d"][2])


if __name__ == "__main__":
    unittest.main()

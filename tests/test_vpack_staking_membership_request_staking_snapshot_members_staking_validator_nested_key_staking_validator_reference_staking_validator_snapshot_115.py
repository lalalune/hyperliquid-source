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


# dest xmm0, SRC1 xmm2 (VEX.vvvv), SRC2 xmm1 (r/m); verified
# with as/objdump (vpackusdw is the 0F38 form, C4 only).
CASES = {'vpacksswb': [197, 233, 99, 193],
         'vpackuswb': [197, 233, 103, 193],
         'vpackssdw': [197, 233, 107, 193],
         'vpackusdw': [196, 226, 105, 43, 193]}
# dest xmm8, SRC1 xmm10, SRC2 xmm9 (three-byte VEX).
EXT = {'vpacksswb': [196, 65, 41, 99, 193],
       'vpackuswb': [196, 65, 41, 103, 193],
       'vpackssdw': [196, 65, 41, 107, 193],
       'vpackusdw': [196, 66, 41, 43, 193]}


def pack(lanes, size):
    value = 0
    for i, lane in enumerate(lanes):
        value |= (lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
    return value


def expected(op, src1, src2):
    src_size, dst_size = (4, 2) if op.endswith("dw") else (2, 1)
    low = 0 if "us" in op else -(1 << (8 * dst_size - 1))
    high = ((1 << (8 * dst_size)) - 1 if "us" in op
            else (1 << (8 * dst_size - 1)) - 1)
    lanes = [min(high, max(low, lane)) for lane in src1 + src2]
    return pack(lanes, dst_size)


WORDS1 = [0, 127, 128, -129, 1000, -1000, 45, -45]
WORDS2 = [255, 256, -1, -128, 300, -300, 7, -7]
DWORDS1 = [0, 32767, 32768, -32769]
DWORDS2 = [65535, 65536, -1, -70000]
INPUTS = {op: (WORDS1, WORDS2) if op.endswith("wb")
          else (DWORDS1, DWORDS2)
          for op in CASES}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 1))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(dec(mod, raw[:-1] + [0]).op, op)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 8), ("x", 9), 10))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # L=1 (256-bit) is not this VEX.128 form: #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 237, 99, 193])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    lanes1, lanes2 = INPUTS[op]
                    size = 2 if op.endswith("wb") else 4
                    src1 = pack(lanes1, size)
                    src2 = pack(lanes2, size)
                    want = expected(op, lanes1, lanes2)
                    m = run(mod, raw, {0: (1 << 128) - 1, 1: src2,
                                       2: src1})
                    self.assertEqual(m.xmm[0], want, op)
                    # Memory SRC2.
                    m = run(mod, raw[:-1] + [0],
                            {0: (1 << 128) - 1, 2: src1},
                            {0: 0x1000}, {0x1000: src2})
                    self.assertEqual(m.xmm[0], want, op + " mem")
                    # Extended registers execute.
                    m = run(mod, EXT[op], {9: src2, 10: src1})
                    self.assertEqual(m.xmm[8], want, op + " ext")

if __name__ == "__main__":
    unittest.main()

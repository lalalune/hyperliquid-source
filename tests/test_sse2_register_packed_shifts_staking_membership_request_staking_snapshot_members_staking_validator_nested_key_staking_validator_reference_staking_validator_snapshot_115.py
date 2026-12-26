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
CASES = {'psllw': ([102, 15, 241, 193], 113429186353117788994454767869640081409, 3, 226842795498769083984160223208446885896), 'pslld': ([102, 15, 242, 193], 113429186353117788994454767869640081409, 3, 226868756983065384899761719577617367048), 'psllq': ([102, 15, 243, 193], 113429186353117788994454767869640081409, 3, 226868756983065384899761719577617367048), 'psrlw': ([102, 15, 209, 193], 113429186353117788994454767869640081409, 3, 14175403088795645365149673472529403904), 'psrld': ([102, 15, 210, 193], 113429186353117788994454767869640081409, 3, 14178648274332682979599860518675681280), 'psrlq': ([102, 15, 211, 193], 113429186353117788994454767869640081409, 3, 14178648294139723608165944919209152512), 'psraw': ([102, 15, 225, 193], 113429186353117788994454767869640081409, 3, 14179946348546863355465538721313386496), 'psrad': ([102, 15, 226, 193], 113429186353117788994454767869640081409, 3, 14178648274332682995740761583171538944)}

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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


class RegisterShiftTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_register_shift_count_too_large(self):
        for mod in MODS:
            for op, (raw, before, _src, _after) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw, {0: before, 1: 100})
                    if op in ("psraw", "psrad"):
                        size = 16 if op == "psraw" else 32
                        expected = sum(
                            (((before >> (size * i)) & ((1 << size) - 1))
                             >> (size - 1)) * ((1 << size) - 1) << (size * i)
                            for i in range(128 // size))
                    else:
                        expected = 0
                    self.assertEqual(m.xmm[0], expected)

if __name__ == "__main__":
    unittest.main()

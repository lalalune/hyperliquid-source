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
    machine.k = [0xFFFF] * 8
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


# dest ecx/rcx, source [rax]; P1 by op/W, P2 0x28=L'L01 0x48=L'L10
P1 = {("vcvtss2si", 0): 0x7E, ("vcvtss2si", 1): 0xFE,
      ("vcvttss2si", 0): 0x7E, ("vcvttss2si", 1): 0xFE,
      ("vcvtsd2si", 0): 0x7F, ("vcvtsd2si", 1): 0xFF,
      ("vcvttsd2si", 0): 0x7F, ("vcvttsd2si", 1): 0xFF}
def enc(op, w=0, ll=1):
    return [0x62, 0xF1, P1[(op, w)], 0x28 if ll == 1 else 0x48,
            0x2C if op.startswith("vcvtt") else 0x2D, 0x08]

VECTORS = (('vcvtss2si', 0, 1, 1069547520, 2), ('vcvtss2si', 0, 2, 3217031168, 4294967294), ('vcvtss2si', 0, 1, 1075838976, 2), ('vcvtss2si', 0, 2, 1080033280, 4), ('vcvtss2si', 0, 1, 1056964608, 0), ('vcvtss2si', 0, 2, 3204448256, 0), ('vcvtss2si', 0, 1, 1078523331, 3), ('vcvtss2si', 0, 2, 3226006979, 4294967293), ('vcvtss2si', 0, 1, 2139099700, 2147483648), ('vcvtss2si', 0, 2, 2143294004, 2147483648), ('vcvtss2si', 0, 1, 2139095040, 2147483648), ('vcvtss2si', 0, 2, 4286578688, 2147483648), ('vcvtss2si', 0, 1, 0, 0), ('vcvtss2si', 0, 2, 2147483648, 0), ('vcvtss2si', 0, 1, 1, 0), ('vcvtss2si', 0, 2, 2147483649, 0), ('vcvtss2si', 0, 1, 1325400063, 2147483520), ('vcvtss2si', 0, 2, 1325400064, 2147483648), ('vcvtss2si', 0, 1, 3472883712, 2147483648), ('vcvtss2si', 0, 2, 1325400065, 2147483648), ('vcvtss2si', 0, 1, 1593835519, 2147483648), ('vcvtss2si', 0, 2, 1593835520, 2147483648), ('vcvtss2si', 0, 1, 3741319168, 2147483648), ('vcvtss2si', 0, 2, 2139095039, 2147483648), ('vcvtss2si', 0, 1, 1036831949, 0), ('vcvtss2si', 0, 2, 3184315597, 0), ('vcvtss2si', 1, 1, 1069547520, 2), ('vcvtss2si', 1, 2, 3217031168, 18446744073709551614), ('vcvtss2si', 1, 1, 1075838976, 2), ('vcvtss2si', 1, 2, 1080033280, 4), ('vcvtss2si', 1, 1, 1056964608, 0), ('vcvtss2si', 1, 2, 3204448256, 0), ('vcvtss2si', 1, 1, 1078523331, 3), ('vcvtss2si', 1, 2, 3226006979, 18446744073709551613), ('vcvtss2si', 1, 1, 2139099700, 9223372036854775808), ('vcvtss2si', 1, 2, 2143294004, 9223372036854775808), ('vcvtss2si', 1, 1, 2139095040, 9223372036854775808), ('vcvtss2si', 1, 2, 4286578688, 9223372036854775808), ('vcvtss2si', 1, 1, 0, 0), ('vcvtss2si', 1, 2, 2147483648, 0), ('vcvtss2si', 1, 1, 1, 0), ('vcvtss2si', 1, 2, 2147483649, 0), ('vcvtss2si', 1, 1, 1325400063, 2147483520), ('vcvtss2si', 1, 2, 1325400064, 2147483648), ('vcvtss2si', 1, 1, 3472883712, 18446744071562067968), ('vcvtss2si', 1, 2, 1325400065, 2147483904), ('vcvtss2si', 1, 1, 1593835519, 9223371487098961920), ('vcvtss2si', 1, 2, 1593835520, 9223372036854775808), ('vcvtss2si', 1, 1, 3741319168, 9223372036854775808), ('vcvtss2si', 1, 2, 2139095039, 9223372036854775808), ('vcvtss2si', 1, 1, 1036831949, 0), ('vcvtss2si', 1, 2, 3184315597, 0), ('vcvttss2si', 0, 1, 1069547520, 1), ('vcvttss2si', 0, 2, 3217031168, 4294967295), ('vcvttss2si', 0, 1, 1075838976, 2), ('vcvttss2si', 0, 2, 1080033280, 3), ('vcvttss2si', 0, 1, 1056964608, 0), ('vcvttss2si', 0, 2, 3204448256, 0), ('vcvttss2si', 0, 1, 1078523331, 3), ('vcvttss2si', 0, 2, 3226006979, 4294967293), ('vcvttss2si', 0, 1, 2139099700, 2147483648), ('vcvttss2si', 0, 2, 2143294004, 2147483648), ('vcvttss2si', 0, 1, 2139095040, 2147483648), ('vcvttss2si', 0, 2, 4286578688, 2147483648), ('vcvttss2si', 0, 1, 0, 0), ('vcvttss2si', 0, 2, 2147483648, 0), ('vcvttss2si', 0, 1, 1, 0), ('vcvttss2si', 0, 2, 2147483649, 0), ('vcvttss2si', 0, 1, 1325400063, 2147483520), ('vcvttss2si', 0, 2, 1325400064, 2147483648), ('vcvttss2si', 0, 1, 3472883712, 2147483648), ('vcvttss2si', 0, 2, 1325400065, 2147483648), ('vcvttss2si', 0, 1, 1593835519, 2147483648), ('vcvttss2si', 0, 2, 1593835520, 2147483648), ('vcvttss2si', 0, 1, 3741319168, 2147483648), ('vcvttss2si', 0, 2, 2139095039, 2147483648), ('vcvttss2si', 0, 1, 1036831949, 0), ('vcvttss2si', 0, 2, 3184315597, 0), ('vcvttss2si', 1, 1, 1069547520, 1), ('vcvttss2si', 1, 2, 3217031168, 18446744073709551615), ('vcvttss2si', 1, 1, 1075838976, 2), ('vcvttss2si', 1, 2, 1080033280, 3), ('vcvttss2si', 1, 1, 1056964608, 0), ('vcvttss2si', 1, 2, 3204448256, 0), ('vcvttss2si', 1, 1, 1078523331, 3), ('vcvttss2si', 1, 2, 3226006979, 18446744073709551613), ('vcvttss2si', 1, 1, 2139099700, 9223372036854775808), ('vcvttss2si', 1, 2, 2143294004, 9223372036854775808), ('vcvttss2si', 1, 1, 2139095040, 9223372036854775808), ('vcvttss2si', 1, 2, 4286578688, 9223372036854775808), ('vcvttss2si', 1, 1, 0, 0), ('vcvttss2si', 1, 2, 2147483648, 0), ('vcvttss2si', 1, 1, 1, 0), ('vcvttss2si', 1, 2, 2147483649, 0), ('vcvttss2si', 1, 1, 1325400063, 2147483520), ('vcvttss2si', 1, 2, 1325400064, 2147483648), ('vcvttss2si', 1, 1, 3472883712, 18446744071562067968), ('vcvttss2si', 1, 2, 1325400065, 2147483904), ('vcvttss2si', 1, 1, 1593835519, 9223371487098961920), ('vcvttss2si', 1, 2, 1593835520, 9223372036854775808), ('vcvttss2si', 1, 1, 3741319168, 9223372036854775808), ('vcvttss2si', 1, 2, 2139095039, 9223372036854775808), ('vcvttss2si', 1, 1, 1036831949, 0), ('vcvttss2si', 1, 2, 3184315597, 0), ('vcvtsd2si', 0, 1, 4609434218613702656, 2), ('vcvtsd2si', 0, 2, 13832806255468478464, 4294967294), ('vcvtsd2si', 0, 1, 4612811918334230528, 2), ('vcvtsd2si', 0, 2, 4615063718147915776, 4), ('vcvtsd2si', 0, 1, 4602678819172646912, 0), ('vcvtsd2si', 0, 2, 13826050856027422720, 0), ('vcvtsd2si', 0, 1, 4614256656552045848, 3), ('vcvtsd2si', 0, 2, 13837628693406821656, 4294967293), ('vcvtsd2si', 0, 1, 9218888453225749180, 2147483648), ('vcvtsd2si', 0, 2, 9221140253039434428, 2147483648), ('vcvtsd2si', 0, 1, 9218868437227405312, 2147483648), ('vcvtsd2si', 0, 2, 18442240474082181120, 2147483648), ('vcvtsd2si', 0, 1, 0, 0), ('vcvtsd2si', 0, 2, 9223372036854775808, 0), ('vcvtsd2si', 0, 1, 1, 0), ('vcvtsd2si', 0, 2, 9223372036854775809, 0), ('vcvtsd2si', 0, 1, 4746794007244308480, 2147483647), ('vcvtsd2si', 0, 2, 4746794007248502784, 2147483648), ('vcvtsd2si', 0, 1, 13970166044103278592, 2147483648), ('vcvtsd2si', 0, 2, 4746794007249551360, 2147483648), ('vcvtsd2si', 0, 1, 4890909195324358655, 2147483648), ('vcvtsd2si', 0, 2, 4890909195324358656, 2147483648), ('vcvtsd2si', 0, 1, 14114281232179134464, 2147483648), ('vcvtsd2si', 0, 2, 9218868437227405311, 2147483648), ('vcvtsd2si', 0, 1, 4591870180066957722, 0), ('vcvtsd2si', 0, 2, 13815242216921733530, 0), ('vcvtsd2si', 0, 1, 4746794007246405632, 2147483648), ('vcvtsd2si', 0, 2, 13970166044101181440, 2147483648), ('vcvtsd2si', 1, 1, 4609434218613702656, 2), ('vcvtsd2si', 1, 2, 13832806255468478464, 18446744073709551614), ('vcvtsd2si', 1, 1, 4612811918334230528, 2), ('vcvtsd2si', 1, 2, 4615063718147915776, 4), ('vcvtsd2si', 1, 1, 4602678819172646912, 0), ('vcvtsd2si', 1, 2, 13826050856027422720, 0), ('vcvtsd2si', 1, 1, 4614256656552045848, 3), ('vcvtsd2si', 1, 2, 13837628693406821656, 18446744073709551613), ('vcvtsd2si', 1, 1, 9218888453225749180, 9223372036854775808), ('vcvtsd2si', 1, 2, 9221140253039434428, 9223372036854775808), ('vcvtsd2si', 1, 1, 9218868437227405312, 9223372036854775808), ('vcvtsd2si', 1, 2, 18442240474082181120, 9223372036854775808), ('vcvtsd2si', 1, 1, 0, 0), ('vcvtsd2si', 1, 2, 9223372036854775808, 0), ('vcvtsd2si', 1, 1, 1, 0), ('vcvtsd2si', 1, 2, 9223372036854775809, 0), ('vcvtsd2si', 1, 1, 4746794007244308480, 2147483647), ('vcvtsd2si', 1, 2, 4746794007248502784, 2147483648), ('vcvtsd2si', 1, 1, 13970166044103278592, 18446744071562067968), ('vcvtsd2si', 1, 2, 4746794007249551360, 2147483648), ('vcvtsd2si', 1, 1, 4890909195324358655, 9223372036854774784), ('vcvtsd2si', 1, 2, 4890909195324358656, 9223372036854775808), ('vcvtsd2si', 1, 1, 14114281232179134464, 9223372036854775808), ('vcvtsd2si', 1, 2, 9218868437227405311, 9223372036854775808), ('vcvtsd2si', 1, 1, 4591870180066957722, 0), ('vcvtsd2si', 1, 2, 13815242216921733530, 0), ('vcvtsd2si', 1, 1, 4746794007246405632, 2147483648), ('vcvtsd2si', 1, 2, 13970166044101181440, 18446744071562067968), ('vcvttsd2si', 0, 1, 4609434218613702656, 1), ('vcvttsd2si', 0, 2, 13832806255468478464, 4294967295), ('vcvttsd2si', 0, 1, 4612811918334230528, 2), ('vcvttsd2si', 0, 2, 4615063718147915776, 3), ('vcvttsd2si', 0, 1, 4602678819172646912, 0), ('vcvttsd2si', 0, 2, 13826050856027422720, 0), ('vcvttsd2si', 0, 1, 4614256656552045848, 3), ('vcvttsd2si', 0, 2, 13837628693406821656, 4294967293), ('vcvttsd2si', 0, 1, 9218888453225749180, 2147483648), ('vcvttsd2si', 0, 2, 9221140253039434428, 2147483648), ('vcvttsd2si', 0, 1, 9218868437227405312, 2147483648), ('vcvttsd2si', 0, 2, 18442240474082181120, 2147483648), ('vcvttsd2si', 0, 1, 0, 0), ('vcvttsd2si', 0, 2, 9223372036854775808, 0), ('vcvttsd2si', 0, 1, 1, 0), ('vcvttsd2si', 0, 2, 9223372036854775809, 0), ('vcvttsd2si', 0, 1, 4746794007244308480, 2147483647), ('vcvttsd2si', 0, 2, 4746794007248502784, 2147483648), ('vcvttsd2si', 0, 1, 13970166044103278592, 2147483648), ('vcvttsd2si', 0, 2, 4746794007249551360, 2147483648), ('vcvttsd2si', 0, 1, 4890909195324358655, 2147483648), ('vcvttsd2si', 0, 2, 4890909195324358656, 2147483648), ('vcvttsd2si', 0, 1, 14114281232179134464, 2147483648), ('vcvttsd2si', 0, 2, 9218868437227405311, 2147483648), ('vcvttsd2si', 0, 1, 4591870180066957722, 0), ('vcvttsd2si', 0, 2, 13815242216921733530, 0), ('vcvttsd2si', 0, 1, 4746794007246405632, 2147483647), ('vcvttsd2si', 0, 2, 13970166044101181440, 2147483649), ('vcvttsd2si', 1, 1, 4609434218613702656, 1), ('vcvttsd2si', 1, 2, 13832806255468478464, 18446744073709551615), ('vcvttsd2si', 1, 1, 4612811918334230528, 2), ('vcvttsd2si', 1, 2, 4615063718147915776, 3), ('vcvttsd2si', 1, 1, 4602678819172646912, 0), ('vcvttsd2si', 1, 2, 13826050856027422720, 0), ('vcvttsd2si', 1, 1, 4614256656552045848, 3), ('vcvttsd2si', 1, 2, 13837628693406821656, 18446744073709551613), ('vcvttsd2si', 1, 1, 9218888453225749180, 9223372036854775808), ('vcvttsd2si', 1, 2, 9221140253039434428, 9223372036854775808), ('vcvttsd2si', 1, 1, 9218868437227405312, 9223372036854775808), ('vcvttsd2si', 1, 2, 18442240474082181120, 9223372036854775808), ('vcvttsd2si', 1, 1, 0, 0), ('vcvttsd2si', 1, 2, 9223372036854775808, 0), ('vcvttsd2si', 1, 1, 1, 0), ('vcvttsd2si', 1, 2, 9223372036854775809, 0), ('vcvttsd2si', 1, 1, 4746794007244308480, 2147483647), ('vcvttsd2si', 1, 2, 4746794007248502784, 2147483648), ('vcvttsd2si', 1, 1, 13970166044103278592, 18446744071562067968), ('vcvttsd2si', 1, 2, 4746794007249551360, 2147483648), ('vcvttsd2si', 1, 1, 4890909195324358655, 9223372036854774784), ('vcvttsd2si', 1, 2, 4890909195324358656, 9223372036854775808), ('vcvttsd2si', 1, 1, 14114281232179134464, 9223372036854775808), ('vcvttsd2si', 1, 2, 9218868437227405311, 9223372036854775808), ('vcvttsd2si', 1, 1, 4591870180066957722, 0), ('vcvttsd2si', 1, 2, 13815242216921733530, 0), ('vcvttsd2si', 1, 1, 4746794007246405632, 2147483647), ('vcvttsd2si', 1, 2, 13970166044101181440, 18446744071562067969))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op in P1:
                    row = dec(mod, enc(op[0], op[1]))
                    mem = 4 if "ss" in op[0] else 8
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                     (op[0], ("r", 1), ("m", 0, None, 1, 0, False),
                                      mem, 6, 8 if op[1] else 4))
                    self.assertEqual(dec(mod, enc(op[0], op[1], ll=2)).op, op[0])
                # disp8 scaled by mem width: ss [rax+4], sd [rax+8]
                row = dec(mod, [0x62, 0xF1, 0x7E, 0x28, 0x2D, 0x48, 0x01])
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, [0x62, 0xF1, 0x7F, 0x48, 0x2D, 0x48, 0x01])
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 8, False), 7))
                row = dec(mod, [0x62, 0xF1, 0xFE, 0x28, 0x2D, 0x48, 0xFE])
                self.assertEqual(row.b, ("m", 0, None, 1, -8, False))
                # high dest r11, SIB [rcx+r8]: P0 0x31 (R=0,X=0)
                row = dec(mod, [0x62, 0x31, 0x7E, 0x28, 0x2D, 0x1C, 0x01])
                self.assertEqual((row.a, row.b), (("r", 11), ("m", 1, 8, 1, 0, False)))
                for raw in ([0x62, 0xF1, 0x7E, 0x08, 0x2D, 0x08],  # L'L=00 separate
                            [0x62, 0xF1, 0x7F, 0x08, 0x2C, 0x08],
                            [0x62, 0xF1, 0x7E, 0x68, 0x2D, 0x08],  # L'L=11 #UD
                            [0x62, 0xF1, 0x7F, 0x68, 0x2D, 0x08],
                            [0x62, 0xF1, 0x7E, 0x2A, 0x2D, 0x08],  # writemask aaa=2 #UD
                            [0x62, 0xFF, 0x7F, 0x4A, 0x2C, 0x08],
                            [0x62, 0xF1, 0x7E, 0xAA, 0x2D, 0x08],  # z+mask #UD
                            [0x62, 0xF1, 0x7E, 0xA8, 0x2D, 0x08],  # z #UD
                            [0x62, 0xF1, 0x7E, 0x38, 0x2D, 0x08],  # EVEX.b mem #UD
                            [0x62, 0xF1, 0x7E, 0x38, 0x2D, 0xC9],  # SAE reg separate
                            [0x62, 0xF1, 0x7E, 0x28, 0x2D, 0xC9],  # register src separate
                            [0x62, 0xF1, 0x06, 0x28, 0x2D, 0x08],  # vvvv != 1111
                            [0x62, 0xF1, 0x7E, 0x20, 0x2D, 0x08],  # V'=0
                            [0x62, 0xE1, 0x7E, 0x28, 0x2D, 0x08],  # R'=0
                            [0x62, 0xF1, 0x7C, 0x28, 0x2D, 0x08],  # pp=00
                            [0x62, 0xF1, 0x7D, 0x28, 0x2D, 0x08],  # pp=66
                            [0x62, 0xF1, 0x7A, 0x28, 0x2D, 0x08],  # U=0
                            [0x62, 0xF0, 0x7E, 0x28, 0x2D, 0x08],  # m-mmmm=00
                            [0x62, 0xF2, 0x7E, 0x28, 0x2D, 0x08],  # m-mmmm=0F38
                            [0x62, 0xF3, 0x7E, 0x28, 0x2D, 0x08],  # m-mmmm=0F3A
                            [0x62, 0xF5, 0x7E, 0x28, 0x2D, 0x08],  # reserved P0
                            [0x62, 0xF1, 0x7E, 0x28, 0x2A, 0x08],  # opcode 2A diff insn
                            [0x62, 0xF1, 0x7E, 0x28, 0x2E, 0x08],  # opcode 2E
                            [0xF3, 0x62, 0xF1, 0x7E, 0x28, 0x2D, 0x08],
                            [0x48, 0x62, 0xF1, 0x7E, 0x28, 0x2D, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, w, ll, bits, want in VECTORS:
                    m = run(mod, enc(op, w, ll), {}, {0: 0x1000, 1: 0x12345678ABCDEF01},
                            {0x1000: bits})
                    self.assertEqual(m.regs[1], want, (op, w, ll, hex(bits)))
                # disp8 / SIB / dest aliasing base register
                m = run(mod, [0x62, 0xF1, 0x7E, 0x28, 0x2D, 0x48, 0x01], {},
                        {0: 0x1000, 1: 0xFF}, {0x1004: 0x3FC00000})
                self.assertEqual(m.regs[1], 2)
                m = run(mod, [0x62, 0xF1, 0x7F, 0x48, 0x2C, 0x48, 0x01], {},
                        {0: 0x1000, 1: 0xFF}, {0x1008: 0xBFF8000000000000})
                self.assertEqual(m.regs[1], 0xFFFFFFFF)
                m = run(mod, [0x62, 0x31, 0x7E, 0x28, 0x2D, 0x1C, 0x01], {},
                        {1: 0x1000, 8: 0x10, 11: 0xFF}, {0x1010: 0x40600000})
                self.assertEqual(m.regs[11], 4)
                m = run(mod, [0x62, 0xF1, 0xFE, 0x28, 0x2D, 0x00], {},
                        {0: 0x1000}, {0x1000: 0xBFC00000})
                self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFE)


if __name__ == "__main__":
    unittest.main()


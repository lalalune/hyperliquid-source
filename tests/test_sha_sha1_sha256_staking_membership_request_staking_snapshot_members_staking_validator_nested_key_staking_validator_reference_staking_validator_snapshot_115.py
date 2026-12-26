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
CASES = {'sha1nexte': ([15, 56, 200, 193], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 139399333928445980645069139549897097216), 'sha1msg1': ([15, 56, 201, 193], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 340282366920938463455859456391362665854), 'sha1msg2': ([15, 56, 202, 193], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 287935335206569317843166937971686899913), 'sha256rnds2': ([15, 56, 203, 193], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 105592961042070446789172702841638988102), 'sha256msg1': ([15, 56, 204, 193], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 307609349880090824897250277665559796862), 'sha256msg2': ([15, 56, 205, 193], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 293091342589532170344217599195332877020), 'sha1rnds4': ([15, 58, 204, 193, 0], 137269462086865085541390238039692956790, 20011376718272490338853433276725592320, 5670491925232451795303022466913005811)}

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


class ShaTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_sha256rnds2_wk_from_xmm0(self):
        # dest xmm2 = CDGH (IV C,D,G,H high to low), src xmm1 = ABEF,
        # implicit XMM0 low lanes hold W+K for the two rounds.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                cdgh = 80329770110239687207656132408858692889
                abef = 140949571397636515182251868040295502463
                wk = 8158064640682241944
                m = run(mod, [0x0F, 0x38, 0xCB, 0xD1],
                        {0: wk, 1: abef, 2: cdgh})
                self.assertEqual(m.xmm[2], 221103836232110659082170217679358326364)

if __name__ == "__main__":
    unittest.main()

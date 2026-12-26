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


# vmovups/vmovupd load+store and vlddqu load, [rax] / xmm0 (C5+C4)
CASES = {"vmovups": [0xC5, 0xF8, 0x10, 0x00],
         "vmovups_st": [0xC5, 0xF8, 0x11, 0x00],
         "vmovupd": [0xC5, 0xF9, 0x10, 0x00],
         "vmovupd_st": [0xC5, 0xF9, 0x11, 0x00],
         "vlddqu": [0xC5, 0xFB, 0xF0, 0x00],
         "vmovups_c4": [0xC4, 0xE1, 0x78, 0x10, 0x00],
         "vmovupd_st_c4": [0xC4, 0xE1, 0x79, 0x11, 0x00],
         "vlddqu_c4": [0xC4, 0xE1, 0x7B, 0xF0, 0x00],
         "vmovups_rr": [0xC5, 0xF8, 0x10, 0xC1]}

A = 0x4444444433333333 << 64 | 0x2222222211111111


def run_mem(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    machine.regs[0] = 0x1000
    machine.memory.write(0x1000, 16, A)
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for name, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, case=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op,
                                     name.split("_")[0])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for name in ("vmovups", "vmovupd", "vlddqu",
                             "vmovups_c4", "vlddqu_c4"):
                    m = run_mem(mod, CASES[name], {})
                    self.assertEqual(m.xmm[0], A, name)
                for name in ("vmovups_st", "vmovupd_st",
                             "vmovupd_st_c4"):
                    m = run_mem(mod, CASES[name], {0: A})
                    self.assertEqual(m.memory.read(0x1000, 16), A,
                                     name)
                m = run_mem(mod, CASES["vmovups_rr"], {1: A})
                self.assertEqual(m.xmm[0], A)

if __name__ == "__main__":
    unittest.main()

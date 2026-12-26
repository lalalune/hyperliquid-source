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


# vmovlps xmm0, xmm1, [rax] / vmovhps xmm0, xmm1, [rax] /
# vmovlps [rax], xmm0 / vmovhps [rax], xmm0 (C5 and C4 forms)
CASES = {"vmovlps_load": [0xC5, 0xF0, 0x12, 0x00],
         "vmovhps_load": [0xC5, 0xF0, 0x16, 0x00],
         "vmovlps_store": [0xC5, 0xF8, 0x13, 0x00],
         "vmovhps_store": [0xC5, 0xF8, 0x17, 0x00],
         "vmovlps_load_c4": [0xC4, 0xE1, 0x70, 0x12, 0x00],
         "vmovhps_store_c4": [0xC4, 0xE1, 0x78, 0x17, 0x00]}

A = 0x4444444433333333 << 64 | 0x2222222211111111
M = 0xAAAABBBBCCCCDDDD


def run_mem(mod, raw, xmm, mem=M):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    machine.regs[0] = 0x1000
    machine.memory.write(0x1000, 8, mem)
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
                    self.assertEqual(row.op, name.split("_")[0])
                    if name.endswith("_load") or name.endswith("_load_c4"):
                        self.assertEqual(row.a, ("x", 0))
                        self.assertEqual(row.cc, 1)
                    else:
                        self.assertEqual(row.b, ("x", 0))
                        self.assertNotEqual(row.a[0], "x")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # load low: low from m64, high kept from vvvv
                m = run_mem(mod, CASES["vmovlps_load"], {0: 0xFF, 1: A})
                self.assertEqual(m.xmm[0], (A >> 64 << 64) | M)
                m = run_mem(mod, CASES["vmovlps_load_c4"], {0: 0xFF, 1: A})
                self.assertEqual(m.xmm[0], (A >> 64 << 64) | M)
                # load high: high from m64, low kept from vvvv
                m = run_mem(mod, CASES["vmovhps_load"], {0: 0xFF, 1: A})
                self.assertEqual(m.xmm[0], (M << 64) | (A & 0xFFFFFFFFFFFFFFFF))
                # stores write low / high qword, xmm untouched
                m = run_mem(mod, CASES["vmovlps_store"], {0: A}, mem=0)
                self.assertEqual(m.memory.read(0x1000, 8),
                                 A & 0xFFFFFFFFFFFFFFFF)
                self.assertEqual(m.xmm[0], A)
                m = run_mem(mod, CASES["vmovhps_store"], {0: A}, mem=0)
                self.assertEqual(m.memory.read(0x1000, 8), A >> 64)
                m = run_mem(mod, CASES["vmovhps_store_c4"], {0: A}, mem=0)
                self.assertEqual(m.memory.read(0x1000, 8), A >> 64)

if __name__ == "__main__":
    unittest.main()

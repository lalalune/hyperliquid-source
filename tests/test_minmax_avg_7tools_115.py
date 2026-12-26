import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_signer_front_115  # noqa: E402
import bole_index_writer_115  # noqa: E402
import prune_user_states_115  # noqa: E402
import vault_amount_helper115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402
import vault_base_conversion115  # noqa: E402

MODS = (consensus_signer_front_115, bole_index_writer_115, prune_user_states_115, vault_amount_helper115, vault_withdraw_gate_115, vaults_transfer_wrappers_115, vault_base_conversion115,)
OPS = [(218, 'pminub', 1), (222, 'pmaxub', 1), (234, 'pminsw', 2), (238, 'pmaxsw', 2), (224, 'pavgb', 1), (227, 'pavgw', 2)]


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
        return self.read(addr, count)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.stubs = {}
    machine.stub_hooks = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


def expected_op(op, name):
    return op


class FamilyTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for opcode, op, size in OPS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def test_minmax_avg(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0xDA, 0xC1], {0: pack([200, 5], 1), 1: pack([100, 9], 1)})
                self.assertEqual(m.xmm[0], pack([100, 5], 1))
                m = run(mod, [0x66, 0x0F, 0xDE, 0xC1], {0: pack([200, 5], 1), 1: pack([100, 9], 1)})
                self.assertEqual(m.xmm[0], pack([200, 9], 1))
                # pminsw/pmaxsw compare signed: 0xFFFF (-1) < 1
                m = run(mod, [0x66, 0x0F, 0xEA, 0xC1], {0: pack([0xFFFF], 2), 1: pack([1], 2)})
                self.assertEqual(m.xmm[0], pack([0xFFFF], 2))
                m = run(mod, [0x66, 0x0F, 0xEE, 0xC1], {0: pack([0xFFFF], 2), 1: pack([1], 2)})
                self.assertEqual(m.xmm[0], pack([1], 2))
                # pavgb: (1 + 2 + 1) >> 1 = 2; pavgw: (1 + 2 + 1) >> 1 = 2
                m = run(mod, [0x66, 0x0F, 0xE0, 0xC1], {0: pack([1], 1), 1: pack([2], 1)})
                self.assertEqual(m.xmm[0], pack([2], 1))
                m = run(mod, [0x66, 0x0F, 0xE3, 0xC1], {0: pack([1], 2), 1: pack([2], 2)})
                self.assertEqual(m.xmm[0], pack([2], 2))


if __name__ == "__main__":
    unittest.main()

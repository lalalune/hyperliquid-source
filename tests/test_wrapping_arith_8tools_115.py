import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_signing_digest_115  # noqa: E402
import book_slab_link_115  # noqa: E402
import consensus_block_batch_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402
import staking_validator_reference115  # noqa: E402

MODS = (action_wire_signing_digest_115, book_slab_link_115, consensus_block_batch_115, consensus_round_floor_115, evm_keccak_ripemd_115, hl_storage_owned_home_path_115, node115_consensus_timeout_flow, staking_validator_reference115,)
OPS = [(252, 'paddb', 1), (253, 'paddw', 2), (248, 'psubb', 1), (249, 'psubw', 2)]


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

    def test_wrapping_arith_8tools_115(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # paddb: 250 + 10 wraps to 4; psubb: 3 - 5 wraps to 254
                m = run(mod, [0x66, 0x0F, 0xFC, 0xC1], {0: pack([250, 0], 1), 1: pack([10, 0], 1)})
                self.assertEqual(m.xmm[0], pack([4, 0], 1))
                m = run(mod, [0x66, 0x0F, 0xF8, 0xC1], {0: pack([3, 0], 1), 1: pack([5, 0], 1)})
                self.assertEqual(m.xmm[0], pack([254, 0], 1))
                # paddw: 65530 + 10 wraps to 4; psubw: 1 - 2 wraps to 65535
                m = run(mod, [0x66, 0x0F, 0xFD, 0xC1], {0: pack([65530, 0], 2), 1: pack([10, 0], 2)})
                self.assertEqual(m.xmm[0], pack([4, 0], 2))
                m = run(mod, [0x66, 0x0F, 0xF9, 0xC1], {0: pack([1, 0], 2), 1: pack([2, 0], 2)})
                self.assertEqual(m.xmm[0], pack([65535, 0], 2))


if __name__ == "__main__":
    unittest.main()

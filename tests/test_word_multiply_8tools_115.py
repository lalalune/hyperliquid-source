import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_snapshot115  # noqa: E402
import oi_price_gate_115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import transport_peer_json_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_registry_map_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402

MODS = (staking_validator_snapshot115, oi_price_gate_115, staking_validator_nested_key115, transport_peer_json_115, transport_lz4_compress_115, transport_registry_map_115, transport_hpack_encode_115, transport_hpack_decode_115,)
OPS = [(213, 'pmullw', 2), (229, 'pmulhw', 2), (228, 'pmulhuw', 2), (245, 'pmaddwd', 4)]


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

    def test_word_multiply(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # pmullw keeps the low 16 bits: 0x0100 * 0x0200 = 0x00020000 -> 0
                m = run(mod, [0x66, 0x0F, 0xD5, 0xC1], {0: pack([0x0100, 0], 2), 1: pack([0x0200, 0], 2)})
                self.assertEqual(m.xmm[0], pack([0, 0], 2))
                # pmulhw signed: -2 * 0x4000 = -32768 -> high 16 bits 0xFFFF
                m = run(mod, [0x66, 0x0F, 0xE5, 0xC1], {0: pack([0xFFFE], 2), 1: pack([0x4000], 2)})
                self.assertEqual(m.xmm[0], pack([0xFFFF], 2))
                # pmulhuw unsigned: 0xFFFF * 0xFFFF = 0xFFFE0001 -> high 16 bits 0xFFFE
                m = run(mod, [0x66, 0x0F, 0xE4, 0xC1], {0: pack([0xFFFF], 2), 1: pack([0xFFFF], 2)})
                self.assertEqual(m.xmm[0], pack([0xFFFE], 2))
                # pmaddwd: (1*2) + (-1*3) = -1 -> 0xFFFFFFFF dword
                m = run(mod, [0x66, 0x0F, 0xF5, 0xC1], {0: pack([1, 0xFFFF], 2), 1: pack([2, 3], 2)})
                self.assertEqual(m.xmm[0], 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()

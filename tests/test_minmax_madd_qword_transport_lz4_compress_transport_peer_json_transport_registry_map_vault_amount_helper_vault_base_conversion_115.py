import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
import transport_registry_map_115  # noqa: E402
import vault_amount_helper115  # noqa: E402
import vault_base_conversion115  # noqa: E402

MODS = (transport_lz4_compress_115, transport_peer_json_115, transport_registry_map_115, vault_amount_helper115, vault_base_conversion115,)
SKIP = {'transport_lz4_compress_115': ['pmaddwd'], 'transport_peer_json_115': ['pmaddwd'], 'transport_registry_map_115': ['pmaddwd'], 'vault_amount_helper115': ['pmaxsw', 'pmaxub', 'pminsw', 'pminub'], 'vault_base_conversion115': ['pmaxsw', 'pmaxub', 'pminsw', 'pminub']}
OPS = [(0xEA, "pminsw"), (0xEE, "pmaxsw"), (0xDA, "pminub"),
       (0xDE, "pmaxub"), (0xF5, "pmaddwd"), (0xF4, "pmuludq"),
       (0xD4, "paddq"), (0xFB, "psubq")]


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


class MinMaxMaddQwordTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for opcode, op in OPS:
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, opcode, op, left, right, expected):
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op):
                m = run(mod, [0x66, 0x0F, opcode, 0xC1],
                        {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_pminsw_pmaxsw(self):
        left = pack([1, -1, 32767, -32768, 100, -100, 0, 5], 2)
        right = pack([2, -2, -32768, 32767, -100, 100, 0, -5], 2)
        self.check(0xEA, "pminsw", left, right,
                   pack([1, -2, -32768, -32768, -100, -100, 0, -5], 2))
        self.check(0xEE, "pmaxsw", left, right,
                   pack([2, -1, 32767, 32767, 100, 100, 0, 5], 2))

    def test_pminub_pmaxub(self):
        left = pack([0, 255, 10, 200, 100, 1, 2, 254] + [7] * 8, 1)
        right = pack([1, 254, 11, 199, 100, 2, 2, 255] + [9] * 8, 1)
        self.check(0xDA, "pminub", left, right,
                   pack([0, 254, 10, 199, 100, 1, 2, 254] + [7] * 8, 1))
        self.check(0xDE, "pmaxub", left, right,
                   pack([1, 255, 11, 200, 100, 2, 2, 255] + [9] * 8, 1))

    def test_pmaddwd(self):
        left = pack([2, 3, -2, 3, -32768, -32768, 100, -100], 2)
        right = pack([4, 5, 4, 5, -32768, -32768, 100, 100], 2)
        # 8+15=23; -8+15=7; 2^30+2^30 wraps to -2^31; 10000-10000=0
        self.check(0xF5, "pmaddwd", left, right,
                   pack([23, 7, -2147483648, 0], 4))

    def test_pmuludq(self):
        left = (0xFFFFFFFF | (0xDEADBEEF << 32)
                | (0xFFFFFFFF << 64) | (0x12345678 << 96))
        right = (2 | (0xCAFEBABE << 32) | (3 << 64) | (9 << 96))
        expected = (0xFFFFFFFF * 2) | (0xFFFFFFFF * 3 << 64)
        self.check(0xF4, "pmuludq", left, right, expected)

    def test_paddq_psubq(self):
        left = pack([0xFFFFFFFFFFFFFFFF, 5], 8)
        right = pack([1, 7], 8)
        self.check(0xD4, "paddq", left, right, pack([0, 12], 8))
        self.check(0xFB, "psubq", left, right,
                   pack([0xFFFFFFFFFFFFFFFE, -2], 8))


if __name__ == "__main__":
    unittest.main()

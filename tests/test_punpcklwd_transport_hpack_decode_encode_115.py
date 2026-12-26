import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402

MODS = (transport_hpack_decode_115, transport_hpack_encode_115)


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
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = False
    if mem:
        machine.memory.mem.update(mem)
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def words(values):
    out = 0
    for i, v in enumerate(values):
        out |= v << (16 * i)
    return out


class PunpcklwdTests(unittest.TestCase):
    def test_decode_register_form(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x66, 0x0F, 0x61, 0xC8])
                self.assertEqual((ins.op, ins.a, ins.b, ins.width),
                                 ("punpcklwd", ("x", 1), ("x", 0), 16))

    def test_interleaves_low_words(self):
        # dest low words 1,2,3,4 with src low words 5,6,7,8 give
        # 1,5,2,6,3,7,4,8; the high halves of both operands are dropped.
        dest = words([1, 2, 3, 4, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD])
        src = words([5, 6, 7, 8, 0x1111, 0x2222, 0x3333, 0x4444])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x61, 0xC8], {1: dest, 0: src})
                self.assertEqual(m.xmm[1], words([1, 5, 2, 6, 3, 7, 4, 8]))
                self.assertEqual(m.xmm[0], src)

    def test_memory_source(self):
        dest = words([0x10, 0x20, 0x30, 0x40, 0, 0, 0, 0])
        src = words([0x50, 0x60, 0x70, 0x80, 0x99, 0x99, 0x99, 0x99])
        mem = {0x1000 + i: (src >> (8 * i)) & 0xFF for i in range(16)}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # punpcklwd xmm1, [rax] with rax = 0x1000
                m = run(mod, [0x66, 0x0F, 0x61, 0x08], {1: dest},
                        regs={0: 0x1000}, mem=mem)
                self.assertEqual(
                    m.xmm[1],
                    words([0x10, 0x50, 0x20, 0x60, 0x30, 0x70, 0x40, 0x80]))

    def test_mmx_form_without_66_stays_rejected(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x0F, 0x61, 0xC8])


if __name__ == "__main__":
    unittest.main()

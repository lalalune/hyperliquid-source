"""Emulator results the CPU gives for stale-PF shl, memory bt and a zero-count shld."""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_gate_checks_115 as gate  # noqa: E402
import order_value_lookups_115 as lookups  # noqa: E402
import re010_content_map_seq_visitors_115 as visitors  # noqa: E402
import transport_peer_json_115 as peer  # noqa: E402


class FlagFollowups(unittest.TestCase):
    def test_shl_replaces_the_parity_of_the_previous_result(self):
        for value, count, parity in ((1, 1, 0), (3, 1, 1), (1, 8, 1), (0x81, 1, 0)):
            for before in (0, 1):
                m = visitors.Machine.__new__(visitors.Machine)
                m.r = [value] + [0] * 15
                m.flags = dict(z=0, c=0, s=0, o=0, p=before)
                ins = types.SimpleNamespace(op="shl", w=32, a=("r", 0), b=count, cc=None)
                m.step(ins, 0)
                self.assertEqual(m.r[0], value << count)
                self.assertEqual(m.flags["p"], parity, (value, count, before))

    def test_shl_by_zero_keeps_the_flags(self):
        m = visitors.Machine.__new__(visitors.Machine)
        m.r = [1] + [0] * 15
        m.flags = dict(z=1, c=1, s=1, o=1, p=1)
        m.step(types.SimpleNamespace(op="shl", w=32, a=("r", 0), b=0, cc=None), 0)
        self.assertEqual(m.flags, dict(z=1, c=1, s=1, o=1, p=1))

    def bt(self, code, index, memory):
        class Memory:
            def read(self, at, size):
                return int.from_bytes(memory[at - 0x5000:at - 0x5000 + size], "little")

        code = code.ljust(16, b"\x90")
        row = peer.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
        m = peer.Machine.__new__(peer.Machine)
        m.regs = [0x5010, index] + [0] * 14
        m.memory, m.patches, m.intercepts = Memory(), {}, {}
        m.cf = m.zf = m.sf = m.of = m.pf = False
        m.step(row)
        return m.cf

    def test_bt_register_index_leaves_the_memory_operand(self):
        for bit in (0, 7, 31, 32, 70, -1, -9, -100):
            memory = bytearray(64)
            at = 0x10 * 8 + bit
            memory[at >> 3] = 1 << (at & 7)
            self.assertTrue(self.bt(b"\x0f\xa3\x08", bit & 0xFFFFFFFF, memory), bit)
            memory = bytearray(b ^ 0xFF for b in memory)
            self.assertFalse(self.bt(b"\x0f\xa3\x08", bit & 0xFFFFFFFF, memory), bit)

    def test_bt_immediate_index_stays_inside_the_operand(self):
        memory = bytearray(64)
        memory[0x10] = 2
        self.assertTrue(self.bt(b"\x0f\xba\x20\x21", 0, memory))

    def test_zero_count_double_shift_clears_the_upper_half_only(self):
        for module in (gate, lookups):
            for rex, bits, want in ((0, 32, 0x55667788), (0x48, 64, 0x1122334455667788)):
                code = (b"\x48" if rex else b"") + b"\x0f\xa4\xd0\x00"
                m = module.Machine.__new__(module.Machine)
                m.regs = [0x1122334455667788] + [0] * 15
                m.known = [(1 << 64) - 1] * 16
                m.flags = [True, False, True, False]
                m.image = types.SimpleNamespace(data=code)
                insn = types.SimpleNamespace(va=0, off=0, size=len(code), key=(0x0F, 0xA4), rex=rex,
                                             modrm=len(code) - 2, wide16=False, rep=0, target=None)
                m.two_byte(insn, insn.key, bits, 0, 0)
                self.assertEqual(m.regs[0], want)
                self.assertEqual(m.flags, [True, False, True, False])


if __name__ == "__main__":
    unittest.main()

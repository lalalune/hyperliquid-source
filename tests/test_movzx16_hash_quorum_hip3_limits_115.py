#!/usr/bin/env python3
"""MOVZX r/m16 (0F B7) in two #115 tools.

Both interpreters decode and execute the byte sibling MOVZX
r/m8 (0F B6), but the word form fell through to "unsupported
opcode 0xfb7" in both.  Per Intel SDM only the low 16 bits of
the source are read; a 32/64-bit destination is zero-filled
above them, the 66h r16 form leaves bits 63:16 of the
destination untouched, and EFLAGS are not affected.  The
sign-extending neighbour 0F BE and an F2-prefixed form stay
unmodelled.
"""
import importlib.util, pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
MODULES = [load("hash_quorum_state_wire_115"), load("hip3_limits_schema_codec_115")]
class Img:
    def __init__(self, code): self.code = code; self.cache = {}
    def read(self, va, n):
        off = va - 0x1000
        return (self.code + b"\x90" * 16)[off:off + n]
def run(module, hexcode, src=0x112233445566beef, dst=0x99aabbccddeeff00):
    code = bytes.fromhex(hexcode) + b"\xc3"
    machine = module.Machine(Img(code), {})
    machine.regs[0] = dst
    machine.regs[8] = dst
    machine.regs[1] = src
    machine.regs[3] = 0x10000000
    machine.store(0x10000000, src & 0xffff, 2)
    machine.zf = machine.cf = True
    machine.run(0x1000)
    return machine
class Movzx16Test(unittest.TestCase):
    def test_sibling_movzx8_still_works(self):
        for m in MODULES:
            self.assertEqual(run(m, "0fb6c1").regs[0], 0xef)
    def test_word_zero_extend_32_and_64(self):
        for m in MODULES:
            self.assertEqual(run(m, "0fb7c1").regs[0], 0xbeef)
            self.assertEqual(run(m, "480fb7c1").regs[0], 0xbeef)
            self.assertEqual(run(m, "0fb7c1", src=0).regs[0], 0)
            self.assertEqual(run(m, "0fb7c1", src=0xffff).regs[0], 0xffff)
    def test_opsize16_preserves_upper(self):
        for m in MODULES:
            self.assertEqual(run(m, "660fb7c1").regs[0], 0x99aabbccddeebeef)
            # REX.W overrides 66h: full 64-bit zero-extension.
            self.assertEqual(run(m, "66480fb7c1").regs[0], 0xbeef)
    def test_memory_and_rex_r(self):
        for m in MODULES:
            self.assertEqual(run(m, "0fb703").regs[0], 0xbeef)
            self.assertEqual(run(m, "440fb7c1").regs[8], 0xbeef)
    def test_flags_untouched(self):
        for m in MODULES:
            machine = run(m, "0fb7c1", src=0)
            self.assertTrue(machine.zf and machine.cf)
    def test_neighbours_still_rejected(self):
        for m in MODULES:
            for hexcode in ("0fbec1", "f20fb7c1"):
                code = bytes.fromhex(hexcode)
                with self.assertRaises(m.Reject):
                    m.decode(Img(code), 0x1000)
if __name__ == "__main__":
    unittest.main()

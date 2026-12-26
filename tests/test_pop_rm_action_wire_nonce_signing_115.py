import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115 as nonce  # noqa: E402
import action_wire_signing_digest_115 as signing  # noqa: E402

VA = 0x1000
MODULES = (nonce, signing)
RAX, RSP = 0, 4


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


class PopRmTests(unittest.TestCase):
    def test_decode_forms(self):
        # Encodings confirmed with gcc/objdump: pop (%rax)=8f00,
        # pop 0x8(%rsp)=8f442408, popw (%rax)=668f00; sibling
        # push (%rax)=ff30 and pop %rax=58 already decode.
        forms = (("8f00", 8, 2, ("m", 0, None, 1, 0, False)),
                 ("8fc0", 8, 2, ("r", 0)),
                 ("8f442408", 8, 4, ("m", 4, None, 1, 8, False)),
                 ("668f00", 2, 3, ("m", 0, None, 1, 0, False)),
                 ("488f00", 8, 3, ("m", 0, None, 1, 0, False)),
                 ("66488f00", 8, 4, ("m", 0, None, 1, 0, False)))
        for mod in MODULES:
            for code, width, size, operand in forms:
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.width, row.size, row.a),
                                 ("popm", width, size, operand), code)
            self.assertEqual(decode(mod, bytes.fromhex("ff30")).op, "pushm")
            self.assertEqual(decode(mod, bytes.fromhex("58")).op, "pop")
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("8fc8"))  # /1 is not POP

    def test_execute(self):
        for mod in MODULES:
            # pop qword [rax]: stack top lands in heap, rsp += 8.
            emu = mod.Machine(None)
            emu.regs[RSP] = mod.STACK_TOP - 0x100
            emu.regs[RAX] = mod.HEAP_BASE
            emu.memory.write(emu.regs[RSP], 8, 0x1122334455667788)
            emu.zf = emu.cf = emu.sf = emu.of = emu.pf = True
            emu.step(decode(mod, bytes.fromhex("8f00")))
            self.assertEqual(emu.memory.read(mod.HEAP_BASE, 8),
                             0x1122334455667788)
            self.assertEqual(emu.regs[RSP], mod.STACK_TOP - 0xF8)
            self.assertTrue(emu.zf and emu.cf and emu.sf and emu.of and emu.pf)
            # pop rsp (8fc4): the popped value wins over rsp += 8.
            emu = mod.Machine(None)
            emu.regs[RSP] = mod.STACK_TOP - 0x100
            emu.memory.write(emu.regs[RSP], 8, 0x1122334455667788)
            emu.step(decode(mod, bytes.fromhex("8fc4")))
            self.assertEqual(emu.regs[RSP], 0x1122334455667788)
            # popw [rax] (668f00): two-byte slot, rsp += 2.
            emu = mod.Machine(None)
            emu.regs[RSP] = mod.STACK_TOP - 0x100
            emu.regs[RAX] = mod.HEAP_BASE
            emu.memory.write(emu.regs[RSP], 8, 0x1122334455667788)
            emu.memory.write(mod.HEAP_BASE, 8, 0xAABBCCDDEEFF0011)
            emu.step(decode(mod, bytes.fromhex("668f00")))
            self.assertEqual(emu.memory.read(mod.HEAP_BASE, 8),
                             0xAABBCCDDEEFF7788)
            self.assertEqual(emu.regs[RSP], mod.STACK_TOP - 0xFE)

    def test_rsp_wraps_at_64_bits(self):
        # pop qword [rax] with rsp = 2**64 - 4: rsp += 8 wraps to 4,
        # it must not grow past 64 bits to 2**64 + 4.
        for mod in MODULES:
            emu = mod.Machine(None)
            emu.regs[RSP] = (1 << 64) - 4
            emu.regs[RAX] = mod.HEAP_BASE
            emu.memory.statics[(1 << 64) - 4] = 0x1122334455667788
            emu.step(decode(mod, bytes.fromhex("8f00")))
            self.assertEqual(emu.regs[RSP], 4)
            self.assertEqual(emu.memory.read(mod.HEAP_BASE, 8),
                             0x1122334455667788)


if __name__ == "__main__":
    unittest.main()

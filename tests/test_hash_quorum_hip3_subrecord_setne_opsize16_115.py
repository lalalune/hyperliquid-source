#!/usr/bin/env python3
"""Standalone tests: SETNE opcode extension and 66h control-transfer
forms in hash_quorum_state_wire_115 and hip3_subrecord_helpers_115
(#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name in ("elf_index", "fde_extents"):
    stub = types.ModuleType(name)
    stub.sections = lambda data: []
    stub.eh_frame_records = lambda blob, secs: (None, [])
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


quorum = load("hash_quorum_state_wire_115")
subrecord = load("hip3_subrecord_helpers_115")
BOTH = (quorum, subrecord)


class StubImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base, self.cache = bytes(code), base, {}
        self.reloc = {}

    def read(self, va, n):
        chunk = self.code[va - self.base:va - self.base + n]
        return chunk + b"\xcc" * (n - len(chunk))


class SetneExtensionTests(unittest.TestCase):
    def test_nonzero_extension_refused(self):
        # SETNE is 0F 95 /0; /1-/7 in the ModRM reg field are not SETNE.
        for mod in BOTH:
            for code in ([0x0F, 0x95, 0xC8],        # /1, register form
                         [0x0F, 0x95, 0xF8],        # /7, register form
                         [0x0F, 0x95, 0x08],        # /1, memory form [rax]
                         [0x40, 0x0F, 0x95, 0xC8]):  # REX does not rescue /1
                with self.assertRaises(mod.Reject, msg=bytes(code).hex()):
                    mod.decode(StubImage(code), 0x1000)

    def test_setne_controls_decode_and_run(self):
        for mod in BOTH:
            for code in ([0x0F, 0x95, 0xC0],        # setne al
                         [0x0F, 0x95, 0x00],        # setne byte [rax]
                         [0x40, 0x0F, 0x95, 0xC4],  # setne spl (REX form)
                         [0x44, 0x0F, 0x95, 0xC0]):  # REX.R ignored for /0
                ins = mod.decode(StubImage(code), 0x1000)
                self.assertEqual(ins.op, "setne", bytes(code).hex())
                self.assertEqual(ins.length, len(code), bytes(code).hex())
            # Legacy high-byte r/m stays refused: 0f 95 c4 = setne ah.
            with self.assertRaises(mod.Reject):
                mod.decode(StubImage([0x0F, 0x95, 0xC4]), 0x1000)
            # Execution control: setne al; ret, upper bits preserved.
            for zf, want in ((False, 0x1122334455667701),
                             (True, 0x1122334455667700)):
                m = mod.Machine(StubImage([0x0F, 0x95, 0xC0, 0xC3]), {})
                m.regs[0] = 0x11223344556677FF
                m.zf = zf
                m.run(0x1000)
                self.assertEqual(m.regs[0], want)


class Opsize16ControlTests(unittest.TestCase):
    def test_opsize16_ret_refused(self):
        # 66 c3 pops a 16-bit return address; the models run only the
        # 64-bit form. REX.W overrides 66h and stays a 64-bit ret.
        for mod in BOTH:
            with self.assertRaises(mod.Reject):
                mod.decode(StubImage([0x66, 0xC3]), 0x1000)
            for code in ([0xC3], [0x48, 0xC3], [0x66, 0x48, 0xC3]):
                ins = mod.decode(StubImage(code), 0x1000)
                self.assertEqual(ins.op, "ret", bytes(code).hex())
                self.assertEqual(ins.length, len(code), bytes(code).hex())

    def test_opsize16_near_branch_refused(self):
        # 66h near Jcc/CALL/JMP take rel16, not the rel32 both decoders
        # read (hash-quorum already refused these; hip3-subrecord did
        # not). REX.W overrides 66h back to the rel32 form.
        for mod in BOTH:
            for code in ([0x66, 0x0F, 0x84, 0, 0, 0, 0],
                         [0x66, 0x0F, 0x85, 0, 0, 0, 0],
                         [0x66, 0xE8, 0, 0, 0, 0],
                         [0x66, 0xE9, 0, 0, 0, 0]):
                with self.assertRaises(mod.Reject, msg=bytes(code).hex()):
                    mod.decode(StubImage(code), 0x1000)
            ins = mod.decode(StubImage([0x0F, 0x84, 0, 0, 0, 0]), 0x1000)
            self.assertEqual((ins.op, ins.length, ins.target), ("je", 6, 0x1006))
            ins = mod.decode(StubImage([0x66, 0x48, 0xE8, 0, 0, 0, 0]), 0x1000)
            self.assertEqual((ins.op, ins.length, ins.target), ("call", 7, 0x1007))

    def test_opsize16_ff_call_jmp_refused(self):
        # 66 ff /2 and 66 ff /4 are CALL/JMP r/m16; the full-register
        # target the models use would be wrong for the 16-bit form.
        for mod in BOTH:
            with self.assertRaises(mod.Reject):
                mod.decode(StubImage([0x66, 0xFF, 0xE0]), 0x1000)  # jmp ax
            ins = mod.decode(StubImage([0xFF, 0xE0]), 0x1000)      # jmp rax
            self.assertEqual(ins.op, "jmp_reg")
            ins = mod.decode(StubImage([0x66, 0x48, 0xFF, 0xE0]), 0x1000)
            self.assertEqual(ins.op, "jmp_reg")  # REX.W overrides 66h
            # 66 ff /0 is a plain 16-bit inc and stays supported.
            ins = mod.decode(StubImage([0x66, 0xFF, 0xC0]), 0x1000)
            self.assertEqual((ins.op, ins.size), ("inc", 2))
        # hip3-subrecord also models the memory call forms.
        for code in ([0x66, 0xFF, 0x10],              # call word [rax]
                     [0x66, 0xFF, 0x15, 0, 0, 0, 0]):  # call word [rip+0]
            with self.assertRaises(subrecord.Reject, msg=bytes(code).hex()):
                subrecord.decode(StubImage(code), 0x1000)
        ins = subrecord.decode(StubImage([0xFF, 0x10]), 0x1000)
        self.assertEqual(ins.op, "call_mem")
        ins = subrecord.decode(StubImage([0xFF, 0x15, 0, 0, 0, 0]), 0x1000)
        self.assertEqual(ins.op, "call_ind")


if __name__ == "__main__":
    unittest.main()

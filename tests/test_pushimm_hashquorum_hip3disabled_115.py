"""PUSH imm8/imm32 (6a/68) for the hash-quorum-state-wire and
hip3-disabled-state-codec x86-64 interpreters (#115).

Both decoders executed PUSH/POP r64 (50-5f) but refused the immediate
forms 68/6a as unsupported opcodes, although 68 push imm32
(sign-extended to the 8-byte slot; imm16 with a 2-byte slot under
66h) and 6a push imm8 (sign-extended) are the same instruction
family.  The same byte sequences run on both machines.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000


def load(name):
    for stub in ("elf_index", "fde_extents"):
        mod = types.ModuleType(stub)
        mod.sections = lambda data: []
        mod.fde_extents = lambda data: []
        sys.modules.setdefault(stub, mod)
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODS = (load("hash_quorum_state_wire_115"), load("hip3_disabled_state_codec_115"))


class FakeImage:
    def __init__(self, code):
        self._code = code
        self.cache = {}

    def read(self, va, size):
        chunk = self._code[va - ENTRY:va - ENTRY + size]
        return chunk + bytes(size - len(chunk))


def both(code, regs=None):
    out = []
    for mod in MODS:
        machine = mod.Machine(FakeImage(code), {})
        for idx, value in (regs or {}).items():
            machine.regs[idx] = value
        machine.run(ENTRY)
        out.append(machine)
    return out


class PushImm(unittest.TestCase):
    def test_push_imm32_sign_extends(self):
        # push -1; pop rax; ret
        for m in both(bytes.fromhex("68ffffffff58c3")):
            self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFF)
        # push 0x12345678; pop rax; ret
        for m in both(bytes.fromhex("687856341258c3")):
            self.assertEqual(m.regs[0], 0x12345678)
        # push 0x80000000 sign-extends, not zero-extends.
        for m in both(bytes.fromhex("680000008058c3")):
            self.assertEqual(m.regs[0], 0xFFFFFFFF80000000)

    def test_push_imm8_sign_extends(self):
        # push -128; pop rax; ret
        for m in both(bytes.fromhex("6a8058c3")):
            self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFF80)
        # push 127; pop rcx; ret
        for m in both(bytes.fromhex("6a7f59c3")):
            self.assertEqual(m.regs[1], 127)

    def test_push_imm16_two_byte_slot(self):
        # 66 68 0x1234; 66 58 keeps RAX's upper half (2-byte slot).
        for m in both(bytes.fromhex("666834126658c3"), {0: 0x1122334455667788}):
            self.assertEqual(m.regs[0], 0x1122334455661234)


if __name__ == "__main__":
    unittest.main()

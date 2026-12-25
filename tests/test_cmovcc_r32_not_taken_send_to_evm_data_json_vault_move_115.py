"""CMOVcc r32 not-taken semantics for send-to-evm-data-json / vault-move (#115).

Intel CMOVcc: if the condition is not satisfied the destination operand
is not modified.  The 32-bit zero-extension of the destination applies
only when the move actually happens.  Both evaluators used to zero the
upper 32 bits of a 32-bit destination even on a not-taken CMOVcc.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob, sections: (None, [])})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeImage:
    def __init__(self, code):
        self._code = code

    def code(self, va, n):
        return self._code.ljust(n, b"\x90")[:n]


DEST = 0xDEADBEEF12345678
SRC = 0xFFFFFFFF89ABCDEF


class CmovccR32NotTakenTest(unittest.TestCase):
    def run_insn(self, mod, code, zf):
        machine = mod.Machine(FakeImage(code))
        machine.regs[0] = SRC   # rax / eax / ax source
        machine.regs[1] = DEST  # rcx / ecx / cx destination
        machine.zf = zf
        machine.step(0x1000)
        return machine.regs[1]

    def check(self, name):
        mod = load(name)
        # cmove ecx, eax (0f 44 c8), ZF=0: not taken, rcx fully unchanged
        self.assertEqual(self.run_insn(mod, bytes.fromhex("0f44c8"), zf=False), DEST)
        # cmove ecx, eax, ZF=1: taken, eax zero-extended into rcx
        self.assertEqual(self.run_insn(mod, bytes.fromhex("0f44c8"), zf=True), 0x89ABCDEF)
        # cmovne ecx, eax (0f 45 c8), ZF=1: not taken, rcx fully unchanged
        self.assertEqual(self.run_insn(mod, bytes.fromhex("0f45c8"), zf=True), DEST)
        # cmovne ecx, eax, ZF=0: taken, zero-extended
        self.assertEqual(self.run_insn(mod, bytes.fromhex("0f45c8"), zf=False), 0x89ABCDEF)
        # control: cmove rcx, rax (48 0f 44 c8) not taken / taken
        self.assertEqual(self.run_insn(mod, bytes.fromhex("480f44c8"), zf=False), DEST)
        self.assertEqual(self.run_insn(mod, bytes.fromhex("480f44c8"), zf=True), SRC)
        # control: cmove cx, ax (66 0f 44 c8) taken keeps upper bits; not taken unchanged
        self.assertEqual(self.run_insn(mod, bytes.fromhex("660f44c8"), zf=True),
                         0xDEADBEEF1234CDEF)
        self.assertEqual(self.run_insn(mod, bytes.fromhex("660f44c8"), zf=False), DEST)

    def test_send_to_evm_data_json_115(self):
        self.check("send_to_evm_data_json_115")

    def test_vault_move_115(self):
        self.check("vault_move_115")


if __name__ == "__main__":
    unittest.main()

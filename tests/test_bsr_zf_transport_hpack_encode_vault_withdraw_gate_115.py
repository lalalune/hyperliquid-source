"""BSR ZF / zero-source semantics for the HPACK-encode / vault-withdraw tools (#115).

Intel BSR: ZF=1 iff the source operand is 0 (destination undefined then);
ZF=0 otherwise and the destination receives the index of the highest set
bit.  The evaluators used to halt on a zero source and never set ZF.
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


class BsrZfTest(unittest.TestCase):
    def run_insn(self, mod, code, rax, rcx=0xDEADBEEF12345678, zf=True):
        machine = mod.Machine(None)
        machine.regs[mod.RAX] = rax
        machine.regs[mod.RCX] = rcx
        machine.zf = zf
        row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
        machine.step(row)
        return machine

    def check(self, name):
        mod = load(name)
        # bsr ecx, eax with eax=0: ZF=1, no halt, dest left unchanged (undefined)
        m = self.run_insn(mod, bytes.fromhex("0fbdc8"), 0, zf=False)
        self.assertTrue(m.zf)
        self.assertEqual(m.regs[mod.RCX], 0xDEADBEEF12345678)
        # bsr ecx, eax with eax=0x80000000: ZF cleared, index 31, zero-extended
        m = self.run_insn(mod, bytes.fromhex("0fbdc8"), 0xFFFFFFFF80000000, zf=True)
        self.assertFalse(m.zf)
        self.assertEqual(m.regs[mod.RCX], 31)
        # bsr rcx, rax with rax=1<<63: index 63, ZF cleared
        m = self.run_insn(mod, bytes.fromhex("480fbdc8"), 1 << 63, zf=True)
        self.assertFalse(m.zf)
        self.assertEqual(m.regs[mod.RCX], 63)
        # bsr rcx, rax with rax=0: ZF set, dest unchanged
        m = self.run_insn(mod, bytes.fromhex("480fbdc8"), 0, zf=False)
        self.assertTrue(m.zf)
        self.assertEqual(m.regs[mod.RCX], 0xDEADBEEF12345678)
        # bsr cx, ax with ax=0x8000: index 15, upper bits preserved, ZF cleared
        m = self.run_insn(mod, bytes.fromhex("660fbdc8"), 0xFFFF8000, zf=True)
        self.assertFalse(m.zf)
        self.assertEqual(m.regs[mod.RCX], 0xDEADBEEF1234000F)
        # control: lzcnt ecx, eax (f3 0f bd c8) with eax=0 still gives 32, CF=1
        m = self.run_insn(mod, bytes.fromhex("f30fbdc8"), 0, zf=False)
        self.assertEqual(m.regs[mod.RCX], 32)
        self.assertTrue(m.cf)

    def test_transport_hpack_encode_115(self):
        self.check("transport_hpack_encode_115")

    def test_vault_withdraw_gate_115(self):
        self.check("vault_withdraw_gate_115")


if __name__ == "__main__":
    unittest.main()

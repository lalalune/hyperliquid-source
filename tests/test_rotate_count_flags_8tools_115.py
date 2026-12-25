"""Regression test for rol/ror CL count value and CF/OF flags across 8 #115 tools."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob, sections: (None, [])})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod

MODULES = ['re004_action_dispatch_115', 'risk_position_update115', 'staking_membership_request115', 'staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'staking_validator_snapshot115', 'vaults_transfer_wrappers_115']


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRotateCountAndFlags(unittest.TestCase):
    def _run(self, mod, code, regs, cf=False, of=False):
        m = mod.Machine(None)
        for k, v in regs.items():
            m.regs[k] = v
        m.cf = cf
        m.of = of
        padded = code + b"\x90" * 16
        row = mod.decode(lambda va, n: padded[va - 0x1000:va - 0x1000 + n], 0x1000)
        m.step(row)
        return m

    def test_rol_ror_cl_count_and_flags(self):
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                # 48 d3 c0 = rol rax, cl with cl=4 (must read CL=4, not register index 1!)
                m = self._run(mod, bytes.fromhex("48d3c0"), {0: 0x8000000000000001, 1: 4}, cf=False)
                self.assertEqual(m.regs[0], 0x0000000000000018)
                self.assertFalse(m.cf)
                # 48 d3 c8 = ror rax, cl with cl=4 and bit 3 set -> rotates bit 3 into MSB -> CF=1
                m = self._run(mod, bytes.fromhex("48d3c8"), {0: 0x8, 1: 4}, cf=False)
                self.assertEqual(m.regs[0], 0x8000000000000000)
                self.assertTrue(m.cf)
                # 48 c1 c0 01 = rol rax, 1 with MSB=1, bit62=0 -> CF=1, OF=1
                m = self._run(mod, bytes.fromhex("48c1c001"), {0: 0x8000000000000000}, cf=False, of=False)
                self.assertEqual(m.regs[0], 1)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                # 48 c1 c8 01 = ror rax, 1 with LSB=1, MSB=0 -> result MSB=1, bit62=0 -> CF=1, OF=1
                m = self._run(mod, bytes.fromhex("48c1c801"), {0: 1}, cf=False, of=False)
                self.assertEqual(m.regs[0], 0x8000000000000000)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                # Zero masked count preserves CF/OF
                m = self._run(mod, bytes.fromhex("48d3c0"), {0: 0x1234, 1: 64}, cf=True, of=True)
                self.assertEqual(m.regs[0], 0x1234)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)


if __name__ == "__main__":
    unittest.main()

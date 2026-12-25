"""Regression test for integer shl/shr/sar CF and count-1 OF across 15 #115 emulators."""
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

MODULES = ['bridge_eth_event_wire_115', 'consensus_block_batch_115', 'hl_quantities_deploy_dispatch_115', 'hl_storage_owned_home_path_115', 'quantities_price_map_115', 're007_oracle_dispatch_115', 're007_oracle_sum_115', 're19_json_number_tail_115', 'ripemd160_precompile_115', 'staking_admission_gate115', 'staking_membership_request115', 'staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'transport_hpack_encode_115']


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestIntegerShiftCfOf(unittest.TestCase):
    def _run(self, mod, code, rax, cf=False, of=False):
        m = mod.Machine(None)
        m.regs[0] = rax
        m.cf = cf
        m.of = of
        padded = code + b"\x90" * 16
        row = mod.decode(lambda va, n: padded[va - 0x1000:va - 0x1000 + n], 0x1000)
        m.step(row)
        return m

    def test_shl_shr_sar_cf_and_of(self):
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                # 48 d1 e0 = shl rax, 1: MSB=1, bit62=0 -> CF=1, OF=1
                m = self._run(mod, bytes.fromhex("48d1e0"), 0x8000000000000000)
                self.assertEqual(m.regs[0], 0)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                # 48 d1 e8 = shr rax, 1: MSB=1, LSB=1 -> CF=1, OF=1
                m = self._run(mod, bytes.fromhex("48d1e8"), 0x8000000000000001)
                self.assertEqual(m.regs[0], 0x4000000000000000)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                # 48 d1 f8 = sar rax, 1: MSB=1, LSB=1 -> CF=1, OF=0
                m = self._run(mod, bytes.fromhex("48d1f8"), 0x8000000000000001, of=True)
                self.assertEqual(m.regs[0], 0xC000000000000000)
                self.assertTrue(m.cf)
                self.assertFalse(m.of)
                # 48 c1 e8 04 = shr rax, 4 with bit 3 set -> CF=1
                m = self._run(mod, bytes.fromhex("48c1e804"), 0x8)
                self.assertEqual(m.regs[0], 0)
                self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()

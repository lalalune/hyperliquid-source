"""Regression test for scalar movsd/movss 8/4-byte widths across 25 #115 emulators."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = ['evm_create_opcodes_115', 'evm_l1_transfer_json_115', 're015_btreeset_u32_115', 're015_rmp_seq_newtype_115', 're015_rmp_write_uint_b_115', 're015_signed_action_rmp_115', 're11_access_list115', 're11_arith_exp_bitwise115', 're11_blockhash_create115', 're11_call_family115', 're11_context_memory_log115', 're11_sstore_gas115', 're11_stack_control115', 're11_storage_account_extcodecopy115', 're11_storage_cache_load115', 're11_storage_warm115', 're11_transient_storage115', 're11_warm_table115', 're21_storage_opcodes_b115', 're21_transfer_balance115', 'risk_outcome_set_115', 'rmp_map_pairs_115', 'rmp_newtype_forward_115', 'rmp_pair_vec_115', 'send_to_evm_data_json_115']


class _Img:
    blob = bytes(64)
    relative_map = {}
    relative = {}

    def __init__(self, code=b"", va=0x1000):
        self._code = code + b"\x90" * 32
        self._va = va

    def code(self, addr, n):
        off = addr - self._va
        return self._code[off:off + n]

    def offset(self, va):
        return 0


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestScalarSseMoveWidth(unittest.TestCase):
    def _step(self, mod, code, regs=None, xmm=None, mem=None):
        img = _Img(code, 0x1000)
        m = mod.Machine(img)
        base = m.regs[4] + 0x20
        for k, v in (regs or {}).items():
            m.regs[k] = base if v == "BASE" else v
        for k, v in (xmm or {}).items():
            m.xmm[k] = v
        for off, (size, val) in (mem or {}).items():
            m.store(base + off, size, val)
        m.step(0x1000)
        return m, base

    def test_movsd_and_movss_reg_load_store_widths(self):
        hi64 = 0xAABBCCDDEEFF0011 << 64
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                # movsd xmm0, xmm1 (f2 0f 10 c1): copies low 64, preserves high 64
                m, _ = self._step(mod, bytes.fromhex("f20f10c1"), xmm={0: hi64 | 0x1111, 1: (0x9999 << 64) | 0x2222})
                self.assertEqual(m.xmm[0], hi64 | 0x2222)
                # movsd xmm0, [rdi] (f2 0f 10 07): loads 8 bytes and zeroes upper 64 bits
                m, _ = self._step(mod, bytes.fromhex("f20f1007"), regs={7: "BASE"}, xmm={0: hi64 | 0x1111},
                                  mem={0: (8, 0x0102030405060708), 8: (8, 0xDEADBEEFCAFEBABE)})
                self.assertEqual(m.xmm[0], 0x0102030405060708)
                # movsd [rdi], xmm0 (f2 0f 11 07): writes ONLY 8 bytes, preserving [rdi+8..rdi+15]
                m, base = self._step(mod, bytes.fromhex("f20f1107"), regs={7: "BASE"}, xmm={0: hi64 | 0x0102030405060708},
                                     mem={8: (8, 0xDEADBEEFCAFEBABE)})
                self.assertEqual(m.load(base, 8), 0x0102030405060708)
                self.assertEqual(m.load(base + 8, 8), 0xDEADBEEFCAFEBABE)
                # movss [rdi], xmm0 (f3 0f 11 07): writes ONLY 4 bytes, preserving [rdi+4..rdi+15]
                m, base = self._step(mod, bytes.fromhex("f30f1107"), regs={7: "BASE"}, xmm={0: hi64 | 0x1122334455667788},
                                     mem={4: (4, 0xCAFEBABE), 8: (8, 0xDEADBEEF12345678)})
                self.assertEqual(m.load(base, 4), 0x55667788)
                self.assertEqual(m.load(base + 4, 4), 0xCAFEBABE)
                self.assertEqual(m.load(base + 8, 8), 0xDEADBEEF12345678)


if __name__ == "__main__":
    unittest.main()

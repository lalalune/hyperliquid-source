"""Regression test for 66 B8+rw mov r16, imm16 preserving bits 63:16 across 25 #115 emulators."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = ['evm_l1_transfer_json_115', 'evm_log_opcodes_115', 're015_btreeset_u32_115', 're015_rmp_seq_newtype_115', 're015_rmp_write_uint_b_115', 're11_access_list115', 're11_arith_exp_bitwise115', 're11_blockhash_create115', 're11_call_family115', 're11_sstore_gas115', 're11_stack_control115', 're11_storage_cache_load115', 're11_storage_warm115', 're11_transient_storage115', 're11_warm_table115', 're16_db_home_chain115', 're16_state_compose115', 're16_state_materialize115', 're21_caller_deduct115', 're21_storage_opcodes_b115', 're21_transfer_balance115', 'risk_outcome_set_115', 'rmp_newtype_forward_115', 'send_to_evm_data_json_115', 'vault_move_115']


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


class TestMovR16Imm16PreservesUpper(unittest.TestCase):
    def test_66_b8_preserves_bits_63_16_while_32bit_zero_extends(self):
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                # 66 b8 34 12 = mov ax, 0x1234
                m = mod.Machine(_Img(bytes.fromhex("66b83412")))
                m.regs[0] = 0x1122334455667788
                m.step(0x1000)
                self.assertEqual(m.regs[0], 0x1122334455661234)
                # Control: b8 34 12 00 00 = mov eax, 0x1234 zero-extends bits 63:32
                m2 = mod.Machine(_Img(bytes.fromhex("b834120000")))
                m2.regs[0] = 0x1122334455667788
                m2.step(0x1000)
                self.assertEqual(m2.regs[0], 0x0000000000001234)


if __name__ == "__main__":
    unittest.main()

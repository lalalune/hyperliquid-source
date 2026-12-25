"""Regression test for bsr clearing ZF on non-zero source across 41 #115 emulators."""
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

MODULES = ['action_timed_router_115', 'action_wire_nonce_admission_115', 'action_wire_signing_digest_115', 'book_peer_clear_115', 'book_slab_link_115', 'bridge_eth_event_wire_115', 'consensus_block_batch_115', 'consensus_round_floor_115', 'consensus_signer_front_115', 'evm_keccak_ripemd_115', 'fees_credit_caller_115', 'funding_premium115', 'hl_quantities_deploy_dispatch_115', 'hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'node115_consensus_timeout_flow', 'node_runtime_clap_arg_display_115', 'order_band_gates_115', 'qty_map_entry_115', 'quantities_dispatch115', 'quantities_price_map_115', 'quantity_pass_x86_115', 're004_action_dispatch_115', 're007_oracle_dispatch_115', 're007_oracle_sum_115', 're008_listener_chan_115', 're8_quorum_count115', 'ripemd160_precompile_115', 'risk_position_family115', 'risk_position_ratio115', 'risk_position_update115', 'staking_admission_gate115', 'staking_listed_set115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'staking_validator_snapshot115', 'transport_hpack_decode_115', 'transport_lz4_compress_115', 'transport_peer_json_115', 'transport_registry_map_115', 'vaults_transfer_wrappers_115']


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBsrZeroFlagCleared(unittest.TestCase):
    def test_bsr_clears_zf_for_nonzero_source(self):
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                # 48 0f bd c8 = bsr rcx, rax
                m = mod.Machine(None)
                m.regs[0] = 0x8000000000000000
                m.zf = True
                code = bytes.fromhex("480fbdc8") + b"\x90" * 16
                row = mod.decode(lambda va, n, c=code: c[va - 0x1000:va - 0x1000 + n], 0x1000)
                m.step(row)
                self.assertEqual(m.regs[1], 63)
                self.assertFalse(m.zf)


if __name__ == "__main__":
    unittest.main()

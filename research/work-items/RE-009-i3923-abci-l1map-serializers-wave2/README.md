# RE-009-i3923-abci-l1map-serializers-wave2

Clean-room Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`abci` (`#3923`) reconstruction of **71 previously uncompared first-party `L1Map` MessagePack
(`rmp_serde`) serializer FDEs (`19,309 B`)** at **zero non-relocation byte diffs**.

## Method & Scope

- **Source:** `l1map_serializers.rs` (`#![forbid(unsafe_code)]`, zero external Cargo dependencies).
- **Compiler:** `rustc 1.95.0 --edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=true -C codegen-units=1 --emit=obj` (verified bit-identical across two independent builds).
- **Key `#115` codegen finding:** Wrapping `L1MapIter` in a newtype `IterWrap` and invoking `collect_map` through an `#[inline]` `serialize_l1map` shim triggers LLVM SROA scalarization + common-epilogue store merging across `L1Map::Small(VecDeque)` and `L1Map::Large(BTreeMap)`, matching all 12 observed `(K, V)` element strides (`16, 24, 32, 48, 56, 80, 96, 104, 112, 160, 168, 208 B`) instruction-for-instruction.
- **Breakdown (71 FDEs / 19,309 B, 0 non-relocation diffs):**
  - **50** constant-key `rmp_serde` `L1Map` field serializers (`14,438 B`) across 26 recovered `#115` field names (`collected_builder_fees`, `evm_transfer_escrows`, `extra_destination_fractions`, `proposals`, `quote_token_to_status`, `retired_signers`, `token_fees_collected`, `token_name_to_canonical_deployer`, `token_to_approx_usdc_pxs`, `token_to_first_time_enabled_as_quote`, `token_to_pending_evm_contract`, `user_states`, `user_to_display_name`, `validator_to_staged_rewards`, `user_to_evm_to_l1_wei_remaining`, etc.).
  - **3** dynamic-key `rmp_serde` `L1Map` field serializers (`813 B`, `271 B` × 3, stride `32 B`).
  - **18** public `L1Map::serialize` entrypoints (`4,058 B`, strides `16, 24, 48, 56, 80, 96, 104, 112 B`).

## Verification

```bash
python3 -O research/work-items/RE-009-i3923-abci-l1map-serializers-wave2/verify.py --self-test --rebuild
python3 -O -m unittest -v tests/test_abci_i3923_l1map_serializers_wave2_115.py
```

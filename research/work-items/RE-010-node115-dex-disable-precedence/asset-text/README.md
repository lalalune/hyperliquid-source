# RE-010 #3920 DEX asset text to registered oracle value

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 5e66f50ac629f4f4179f2c428f1bcdab955385dc.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/asset-text/replay.sh`.
Requires cached num-traits and autocfg per the replay Cargo.lock.
The log contains tool versions, digests, raw ELF VA ranges, FDEs,
relocations and independent Rust results. No captured execution.

Proof of change: E0599 on the reference. AssetMetadata::register_text
in src/dex-registry/src/registry/decimal.rs now runs parse_value after
the name, key and length guards, before append and [scaling](../asset-scaling/README.md).
0x3c42299 calls 0x43099f0 via 0x64e4e60. The full parser FDE shows
tag 6 copying 16 bytes directly at +4. Other tags retry the same text
as binary64. Signed zero retains bit 31 in flags. Nonfinite, failed
parse and refused conversion yield 0xb0 before any push. Successful
zero reaches rollback 0x152 instead.

The replay binds the two supplied helpers using existing licensed sources.
Slot 0x64e95c0 resolves to [rust_decimal 1.36.0 from_str_exact](../../RE-002-node115-rust-decimal-parse-bindings/roots.tsv)
at 0x5c44210. Slot 0x64e0048 reaches core f64 FromStr at 0x16876b0.
The direct call at 0x4309b04 selects the [two enabled flags](../../RE-008-node115-factor-f64-decimal-source/README.md)
of 0x5c43c60. The replay packs flags, high, low and middle from
unpacked fields. Serialization puts the high word last and would
change 246 of 250 tested payloads. Forcing the float path changes 158.
These are payload differences, not necessarily different final amounts.

## Results and limitations

Test results: Debug and release output agrees byte for byte.

- 177 retained caller fixtures include 158 direct opaque payload transfers,
  three malformed inputs and 16 successful fallbacks. Direct transfers
  reuse the fixture bytes as input and check bypass only.
- 303 retained kernel cases have both flags set and an exactly encodable
  binary64 coefficient and exponent. Scientific text reconstructed from
  the bits triggers real fallback in all 303. All 253 payloads and 50
  refusals agree with the static kernel records.
- Decimal text built from 250 retained mode-2 scaler rows yields 158
  retained records and 92 rollbacks. These reuse the earlier scaler
  cases. Thirteen additional boundary checks include both missing scales,
  half-even ties, the cap, nonfinite and 2^53+1.
- All 16 crate tests pass per profile. tests/registration_pair.rs supplies
  controlled helper results through register_after_stake and OracleStep.
  Two values reach both stores. Negative zero and NaN leave lengths
  unchanged with distinct errors.

The input spellings are synthetic. The production API still takes two
helper bindings and key membership from the caller. Exact grammar,
temporary cleanup, unwind and full compiled identity remain open.
No new byte window, normalization or gate. Next resolve the check at
0x447d760 before metadata admission.

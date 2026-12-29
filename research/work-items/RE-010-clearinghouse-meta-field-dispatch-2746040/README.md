# RE-010 — Clearinghouse top-level state serde field-name dispatcher at `0x2746040`

**0/3235 differing bytes** on Linux x86-64 node #115 after placing 1
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 4/3235 bytes before placement.
The contiguous jump-table block at `0x5f51e8` (`0x5f51e8` (39 slots, len 3..=41)) matches
**0/156 differing bytes** across all 39 slots after
placement. The [offline log](offline.log) records 7 passing Rust
tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its jump table(s).
Rust names and types are inferred. The opaque alternative models an indirect
return; this function only writes the two bytes of `Parsed`.

## Behavior and evidence

| Inferred `Field` | Accepted name(s) | Result bytes at +0, +1 |
| --- | --- | --- |
| `Meta` | `meta` | 9, 0 |
| `UserStates` | `user_states` | 9, 1 |
| `Oracle` | `oracle` | 9, 2 |
| `TotalNetDeposit` | `total_net_deposit` | 9, 3 |
| `TotalNonBridgeDeposit` | `total_non_bridge_deposit` | 9, 4 |
| `PerformAutoDeleveraging` | `perform_auto_deleveraging` | 9, 5 |
| `AdlShortfallRemaining` | `adl_shortfall_remaining` | 9, 6 |
| `Bridge2WithdrawFee` | `bridge2_withdraw_fee` | 9, 7 |
| `DailyExchangeScaledAndRawVlms` | `daily_exchange_scaled_and_raw_vlms` | 9, 8 |
| `HaltedAssets` | `halted_assets` | 9, 9 |
| `OverrideMaxSignedDistancesFromOracle` | `override_max_signed_distances_from_oracle` | 9, 10 |
| `MaxWithdrawLeverage` | `max_withdraw_leverage` | 9, 11 |
| `LastSetGlobalTime` | `last_set_global_time` | 9, 12 |
| `Lnsgt` | `lnsgt` | 9, 13 |
| `UsdcNtlScale` | `usdc_ntl_scale` | 9, 14 |
| `IsolatedExternal` | `isolated_external` | 9, 15 |
| `IsolatedOracle` | `isolated_oracle` | 9, 16 |
| `Moh` | `moh` | 9, 17 |
| `Znfn` | `znfn` | 9, 18 |
| `Ignore` (default) | any other input | 9, 19 |

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x38a9c` to
`.eh_frame+0xaaa18`. The FDE covers `[0x2746040, 0x2746ce3)`,
matching the 24-byte `zR` CIE with empty augmentation (no LSDA, no
`.gcc_except_table`).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x5f51e8` |
| `.rodata.target_fn` +4i (i = 0..38) | `.text.target_fn` | subtable target + 4i | `0x2746040` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2746040` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `0498c1879f6389877bef4fcc746fdf808eba5fd4ce15db447f6ac4b223b1c789` |
| Target and placed function | `9a6feda6820e506a7dd3e45d3b385b2ee236d0a2920b784fcb6ef9228cd2575a` |
| Target and placed jump table(s) | `d0dc937aab0b3386281674bac789449c9e3db3f8ab2b4bcbcf3c2de16b9b6d68` |

## Offline reproduction

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

# RE-012-i3927-node-runtime-first-party-logic-wave4 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`)

## Reconstructed First-Party Windows (+1,413 B, 0 Non-Relocation Diffs)

All 7 windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`), verified globally across all `135,313` `.eh_frame` FDEs in `#115`:

| Window ID | Address Range | Size | Global FDE Hits | Placed Relocs | Raw-Equal Bytes | Label |
|---|---|---:|---:|---:|---:|---|
| `node115-fp-i3927-w4-load-wallet-564a410` | `0x564a410..0x564a676` | 614 B | 1 | 14/19 | 598/614 (97.4%) | node::hl_node::load_wallet (node/src/hl_node.rs:493..494, #3927 wave4) |
| `node115-fp-i3927-w4-drop-node-error-2c95a80` | `0x2c95a80..0x2c95b02` | 130 B | 1 | 2/2 | 130/130 (100.0%) | core::ptr::drop_in_place::<error::NodeError> (16-CGU ThinLTO bt 0x70003, #3927 wave4) |
| `node115-fp-i3927-w4-drop-result-inner-2c83130` | `0x2c83130..0x2c831bf` | 143 B | 1 | 2/3 | 139/143 (97.2%) | core::ptr::drop_in_place::<Result<InnerDrop, error::NodeError>> (#3927 wave4) |
| `node115-fp-i3927-w4-drop-result-okc-2c91250` | `0x2c91250..0x2c91347` | 247 B | 1 | 7/9 | 239/247 (96.8%) | core::ptr::drop_in_place::<Result<OkC, error::NodeError>> (#3927 wave4) |
| `node115-fp-i3927-w4-drop-inner-pair-2c9dc80` | `0x2c9dc80..0x2c9dcdd` | 93 B | 3 | 3/4 | 89/93 (95.7%) | core::ptr::drop_in_place::<InnerPair> (node-runtime CGU 1 callee of 0x2c91250, #3927 wave4) |
| `node115-fp-i3927-w4-drop-inner-pair-2abaac0` | `0x2abaac0..0x2abab1d` | 93 B | 3 | 3/4 | 89/93 (95.7%) | core::ptr::drop_in_place::<InnerPair> (node-runtime CGU 2, #3927 wave4) |
| `node115-fp-i3927-w4-drop-inner-pair-5a50e20` | `0x5a50e20..0x5a50e7d` | 93 B | 3 | 3/4 | 90/93 (96.8%) | core::ptr::drop_in_place::<InnerPair> (node-runtime CGU 3, #3927 wave4) |

- **Totals:** `7` windows, **`+1,413 B`**, `1,233/1,233 B` non-relocation exact (`0` diffs), **`34/45`** relocations placed zero-peeking (`11` honestly masked), **`1,374/1,413 B` (`97.24%`)** byte-for-byte raw-equal (`0x2c95a80` `130/130 B` = `100.00%` raw-equal).

## Zero-Peeking Relocation Oracles

Every placed destination VA is derived before reading a single byte of target `node-runtime` `.text`:
1. Held-out `foundation` windows (`component != "node-runtime"`) inverted uniquely via `.rela.dyn` into `.got`: `_rjem_sdallocx`, `panic_in_cleanup`, `core::result::unwrap_failed`, `core::option::expect_failed`, `<primitive_types::H256 as FromStr>::from_str`.
2. ELF `.rela.plt` + `.plt` resolution of `_Unwind_Resume@plt`.
3. Unique `.rodata` string occurrences (`count == 1`): `"no wallet key provided"`, `"could not parse wallet key"`, `"invalid wallet key"`.
4. Unique `.data.rel.ro` `core::panic::Location` records pointing to unique `.rodata` `"node/src/hl_node.rs"` at lines `493:21`, `493:62`, `494:10`.
5. Internal sibling FDE `0x2c9dc80` called by `0x2c91250`.

## Exception table of `0x564a410` (#11364)

The code of `load_wallet` matched, but its `.gcc_except_table` record did not
([RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md), result `call-site-ranges`).
#115 gives the call to the key parser at `+0x68` the landing pad `+0x248` of the call at `+0x30`, in one row
`0x28+0x45`. The first build compiled the placeholder `sk_from_slice` in the caller's codegen unit, so LLVM saw
that it cannot unwind and left the call out (row `0x28+0x0e`). The placeholder now sits in a module of its own,
`m_sk`, and so in another unit: the caller only sees a declaration, and the record equals #115 (compiled with the
packet's profile, 16 units, on Linux; `tools/unwind_compare_115.py`). The code of all seven windows is unchanged.

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave4/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave4/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave4_115.py -v
```

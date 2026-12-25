# RE-004 #3908: asset name to asset number 0x46aa760 (1,048 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Window: `0x46aa760..0x46aab78`, one complete `.eh_frame` FDE. Component in the owner inventory: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO, 256 codegen units.
  rustc is called directly on two crates of this packet; no Cargo.lock, no registry crate.

## Question

[RE-004-i3908-p02v-assets-near-miss-extents](../RE-004-i3908-p02v-assets-near-miss-extents/README.md) had the behaviour but 1,029 bytes.
Which source gives the compares and stores at the end of #115's body?

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x46aa760` | 1048/1048 | 988 | 15 (60 B) | 0 |

The body is unlinked. The destination of every relocation field was read from #115 and is not placed. Three fields point at the
two-digit decimal table `0x46ea12` of core; the build has it as an undefined symbol, so the packet test compares the 200 bytes instead.

## Observations

- `PURR/USDC` gives 0. `@n` gives `n` for `1 <= n < 100_000_000`. `#n` gives `n + 100_000_000`, stopping at `u64::MAX`.
- `n` must be written in canonical form: the function prints it again and compares the text.
- Everything else gives the error with tag 104 (`0x68`) holding a copy of the name. `Ok` has tag 418 (`0x1a2`).

## Inferences from the build controls

- The addition is a helper that tests the overflow flag and then saturates, and it is inlined only during ThinLTO. Written with
  `checked_add` it folds into one saturating add (974 B here).
- The range is chosen per prefix (`<` for spot, `>=` for outcomes) before one test. One comparison for both gives 1,032 B.
- The error is written out at both places. One shared closure gives 1,053 B.

## Not established

Names, module layout and the error type's other 416 variants are placeholders. Other spellings give the same bytes (for example `match`
instead of `ok_or_else`). No gate changes.

## Registry

The row `node115-fp-i3908-p02v-46aa760` in `research/byte-windows/assets-p02.json` keeps its id and now uses this rebuild.

## Reproduce

    p=research/work-items/RE-004-node115-asset-name-index
    python3 -B $p/verify.py --self-test --rebuild
    python3 -B tools/run_tests.py --only tests/test_asset_name_index_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation. `--rebuild` makes two builds under an empty `CARGO_HOME`,
requires identical output, and requires that the three source controls do not match. `offline.log` is one run.

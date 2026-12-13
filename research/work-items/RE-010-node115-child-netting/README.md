# RE-010 · Child vault netting and position margin, arm 13

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Offline static
analysis and instruction interpretation. Scope covers src/action-dispatch
selection.rs, vault.rs, vault/netting.rs, vault/netting/position.rs and
tests/handler_admission{,/vault,/vault/netting}.rs. It follows the parent
and ordered set checks of RE-010-node115-vault-dispatch.

## Netting loop

* The relative cell at 0x609f00 + 13 × 4 reaches 0x2bdae12. The
  0x2c07730 wrapper calls 0x273f660 at 0x2c07a6d. 0x273fc35 calls
  0x2bde720. At 0x2bded8c the slot 0x64e7890 reaches 0x447adf0
  with DEX 0, exchange +0xb9a, the ordered children, the validated
  perpetual keys, exchange and +0x7d8. 0x447ae0c returns an empty
  map on at most one child.
* 0x447af49 copies each 20-byte key in tree order. 0x447b18e saves
  the first child. 0x447b1c3 and 0x447b242 compute a binary64
  reciprocal once. 0x390d330 visits each market. 0x4717440 and
  0x3ee6740 select an account in the +0x60 map. 0x35be560 (tree)
  or 0x455cb20 (ring) select its position. Missing is zero. Signed
  size is at value +0x10. 0x447b4d9 saturates each addition and
  reports overflow. 0x447b580 multiplies the signed sum as binary64
  by the saved reciprocal and truncates. In particular 49 children
  of size one produce target zero on this path.
* 0x447b67a loads the mark once from +0x20 of the 96-byte row at
  +0x150, indexed modulo 10,000. 0x447b6d0 skips the first child.
  When +0xb9a is 2 the market byte at +0x1c equal to 2 skips the
  transfer. 0x447b949 subtracts the target from **live** size, with
  saturation at 0x447c0d8. Zero advances. Positive gives first child
  on side zero and later child on side one. Negative reverses them.
* 0x447bb71 and 0x447bc1f consume two consecutive IDs with saturation
  at exchange +0x38. The 0x120-byte sides carry tag 1, saved size,
  ID and user. Fee tag 2 and the absent optional entry precede the
  later calls. The 0x278-byte fill has price, asset, quantity and
  product at +0x240, +0x248, +0x250 and +0x258. The timestamp from
  exchange +0x60 is at +0x268, the later child's side at +0x274.
  Unsigned multiplication overflow or a product above 0x7ffffffffffffffe
  skips the candidate **after** both ID writes.
* 0x4486790 calls 0x469b990 twice in side order, even after failure
  of the first check. 0x447bf84 requires both low bits. 0x447bfde
  then calls 0x44859a0 before appending via 0x3cc8eb0 and 0x3f194c0.
  The next pair observes settlement of the prior pair. 0x2bdef61
  calls 0x276d4d0 for each resulting vector with flag word 0x50005.
  0x2bdf0ad calls 0x2419810 before the success store.

## Both margin checks

* 0x469ba11 uses 0x3beb980 with filter zero and mode 1. 0x3bebb18
  skips nonzero tags before lookup. The table at 0x7cf4cc selects
  0x448b847, dividing the unsigned product magnitude by the position's
  divisor. The signed sum starts at account +0x48 and the unsigned sum
  at zero. These agree with the existing vaults direct-divisor helper.
  The floor is the account base minus the positive part of signed sum
  less required amount. A checked floor failure gives status 2.
* 0x42051d0 copies the position on a hit. A miss calls 0x420adb0.
  The market mode is nonzero for an isolated default. 0x3c43150
  resolves the margin table. Given its first row, 0x420aee1 limits
  the low leverage byte to 20. An empty resolved table selects 3.
* 0x469bab2 passes the copied row to 0x448bc30 with price, signed
  delta (positive then negative), balance, floor and current mark.
  At +0x40 of the result is the new balance. 0x469bac4 through
  0x469bb2d combine that balance with the initial account totals.
  Tag 0 includes mark × delta in the first check. Tag 1 also tests
  the new position value plus accumulator. Both bounds are inclusive
  at -100. These are the inputs to clearinghouse::position_risk's
  evaluate_margin_test.
* The new Rust update handles the zero copy, plain change, opening,
  proportional and value closes, reopen on sign crossing, fee divisor,
  floor and the exact-close balance fold. See RE-007-position-update-115
  for the instruction-level derivation. Arithmetic faults and panics
  are safe stops. The copy retains partial mutations in the comparison.

## Replay

```sh
e=research/work-items/RE-010-node115-child-netting
python3 -B "$e/verify.py"
python3 -B research/work-items/RE-010-node115-vault-dispatch/verify.py
python3 -B "$e/compare.py"
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib --test handler_admission netting
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
for c in vaults node115-quantity-source clearinghouse l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Python 3.14 with Capstone 5.0.7 checks 31 full FDE hashes and decodes,
2,228 independently mutated instructions, one switch cell, 12 relative
slots and seven data controls. compare.py runs the repository's existing
interpreter over the pinned 804 instructions of 0x448bc30 using the
named, grid and 9,000 seeded synthetic cases. The report and panic
slots are recording substitutes. It never starts the captured program.
Two independent compilations of the Rust source with rustc 1.95.0
(opt-level 0 and 3) agree on all 10,144 cases, including 3,214 errors,
68 division faults and one fee panic. This checks the outcome class,
balance, all nine record fields and ordered report locations. The
probe does not construct a panic payload. Twelve single-column
corruptions were rejected. The logs preserve hashes of the raw rows.

Eight focused checks and strict Clippy passed. The wider suites passed
197 dispatch tests per profile, 12 vault, 9 quantity, 11 clearinghouse,
8 shared, 66 wire, 77 exchange and 10 local node tests. Logs abbreviate
local paths. A corrupt extreme input first reached an invalid product
in the account fold. The regression keeps that stop and separately uses
a higher price to isolate the saturating difference and product skip.

## Boundaries

The host supplies an admitted request, matching DEX 0 tables in native
order, the exchange clock, present position details and market defaults.
An absent detail projection has zero extra words. The existing ledger
holds position sizes, modes and divisors. At this stage Effects supplies
0x44859a0 settlement and the final event sinks. Tests implement controlled
size changes to verify the loop's live ordering. Full fees, account and
exchange side effects beyond those calls, native panic paths, unused
diagnostics, memory layout and exact bytes are outside this packet.
The empty admission path has no projected events. No milestone changed.

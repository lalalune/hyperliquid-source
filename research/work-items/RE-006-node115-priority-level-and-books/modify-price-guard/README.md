# RE-006 #3915 · Orderbook size change and price sign

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Paired test and suite base `045595adaa1a6fce15a43bd2d9c03713a9308a58`.
Replay of `83d4a33f565548ed2068721e5cc25a23a3d5474f` with the
`priority_level.rs` conflict resolved to keep `Level::replace_size` from
`6ce5cbbfae5eff1909225ae9bbed1ea4086c488d` for both level-backed modification
and partial fills. Only the absent-level branch replaces the book total alone.
This qualifies section 3 of
the parent packet for the 712-byte producer only.

## Static observations

[static.log](static.log) includes the direct call at ELF VA 0x23f20f0 and the
471-byte unwind range [0x25da200,0x25da3d7). Equality jumps to the epilogue from
0x25da21b. Otherwise the +0xe0 store at 0x25da234 precedes the vector length
store at 0x25da2c6. R9 was saved in RBX and R8 in R15. Each first-total
store through R15 (0x25da2ec, 0x25da301, 0x25da356) leads to a test of RBX.

* Nonzero takes 0x25da309. Both +0x70 stores jump to the epilogue, including
  the carry path via 0x25da395.
* Zero takes 0x25da35e. The compared word came from +0xb0 via 0x25da251
  and 0x25da272. The `78 31` at 0x25da364 branches on sign to 0x25da397.
  The 43-byte Result unwrap message and relocated location at 0x642f9c8
  identify `l1/src/book/level.rs:32:54`. The call through 0x64df6a0 resolves
  to 0x1680c30, ending in a call followed by a trap byte.

## Rust projection and controls

`src/node115-orderbook/src/priority_level.rs` models R9 as an optional level
in `OrderRecord::modify_sz`. The queue always supplies it. Names for the
aggregates and price follow the parent projection and remain inferred.
The signed-to-unsigned unwrap models the panic edge. Its debug payload,
outer rollback and actual caller reachability of corrupt prices are unknown.

[before.log](before.log) shows the queue returning NegativePriceKey (exit 101).
[after.log](after.log) shows the same injected sign bit, first-total borrow
and distinct level total passing. With no level the two adjacent prices
2^63−1 and 2^63 preserve the same writes, with a caught Rust panic only
at 2^63. Equal size skips even a prospective borrow. All 3 focused tests
and 31/31 crate tests pass, including partial-fill saturation in both debug
and release. Logs omit compilation paths and retain suite
summaries. No ELF execution, byte comparison, helper closure or gate claim.
Next trace R9 provenance across the caller's joins.

## Replay from repository root

GNU binutils 2.42, existing `make fde-index` output, trailing spaces stripped, no operand masking.

```sh
elf=artifacts/node/115/hl-node
sha256sum "$elf"
grep '^0x25da200' work/index/node-115-fde.tsv
objdump -d -Mintel -w --start-address=0x23f20ed --stop-address=0x23f20f5 "$elf"
objdump -d -Mintel -w --start-address=0x25da200 --stop-address=0x25da3d7 "$elf"
readelf -rW "$elf" | grep -E '^0+(64df6a0|642f9c8) '
objdump -s --start-address=0x5ee1af --stop-address=0x5ee1da "$elf"
objdump -s --start-address=0x642f9c8 --stop-address=0x642f9e0 "$elf"
objdump -s --start-address=0x4308d3 --stop-address=0x4308e7 "$elf"
objdump -d -Mintel -w --start-address=0x1680c79 --stop-address=0x1680c83 "$elf"
```

Stable rustc 1.97.1 and cargo 1.97.1, debug and release profiles, checked-in lock.
For the paired run use only the first test and its helpers from
`src/node115-orderbook/tests/modify_price_guard.rs` (through the first
closing brace after `fn present_level_`) on base and fixed sources.
Then use the complete test file on the fix for the last three commands.

```sh
export CARGO_TARGET_DIR=$PWD/work/guard3915/target
s=src/node115-orderbook
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test modify_price_guard
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test modify_price_guard -- --nocapture --test-threads=1
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml"
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --release
```

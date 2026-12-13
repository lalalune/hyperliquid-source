# RE-010 · Central validator and staking handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. The component is
`action-dispatch`. Source changes are in `src/action-dispatch/src/accounts.rs`,
`src/action-dispatch/src/selection.rs` and its `tests/handler_admission.rs`.
All linked addresses are observations from the static ELF. Local tests run
the Rust reconstruction only.

## Rebuilt entry points

| Arm | Full FDE | Dynamic target | Raw equal | Equal outside relocation fields |
| --- | --- | --- | ---: | ---: |
| 16 RegisterValidator | 0x2c06da0..0x2c0725f | 0x64e7868 → 0x36c8a10 | 1161/1215 | 1159/1159 |
| 41 ValidatorSignWithdrawal | 0x2c103b0..0x2c10891 | 0x64e6a70 → 0x44d7210 | 1197/1249 | 1193/1193 |
| 63 CUserModify | 0x2c1cbd0..0x2c1d064 | 0x64e7870 → 0x3c3f420 | 1120/1172 | 1116/1116 |

`handlers.patch` changes only Rust source in the
[account wrapper experiment](../RE-010-node115-account-wrappers/README.md).
The experiment projects exchange offsets and uses opaque boundaries
including `boundary.rs`. The action pointer and helper state in that
projection have no claimed pointee layout. The first two calls pass
different validator state arguments. Arm 63 copies the caller, rejects
mode 3, copies three time words from exchange +0x60 and invokes a unit
returning function with staking state at +0xd88. The patched sources build
twice with Rust 1.95.0, optimization, overflow checks, 16 codegen units
and thin LTO. The 42 four-byte relocation fields come from ELF objects.
`verify.py` checks each call or data destination and relative binding,
including lookup helpers and cleanup. It flips each entry opcode and
each masked operand in memory. A changed operand survives normalization
but fails its target check. `records.json` and `rebuilt.hex` preserve
the raw results. Two other projected wrappers fail comparison before
normalization. Arm 11 has 1,304 bytes against 1,306. Arm 60 has 1,337
against 1,334. Both unlinked bodies and all their fields are retained
in the unmatched records.

## State effects and limits

`paths.py` authenticates the two input bindings and two state routes
independently of the compiler comparison. `paths.json` includes the
18 FDE digests and 233 instruction witnesses. It checks the signed
relative switch cells at 0x609f00, ten relative relocations and three
constant ranges. All 250 selected sites have mutation controls.

* Arm 16 tests the payload key +0x40..+0x60 against 32-byte keys in
  the tree at (exchange +0x3f08) +0x68. A miss reaches 0x36c90f6
  with 0x98. The word at payload +0xc0 establishes a minimum readable
  prefix of 196 bytes. The continuation receives this prefix, mode
  and key at the call to slot 0x64e2068. Key decompression, subsequent
  signature checks and registration writes remain open.
* At 0x44d7270..0x44d727d arm 41 rejects the unsigned first payload
  qword at or above 0x0ccccccccccccccc with 0x154 and that qword.
  The two qwords, the 72-byte signature storage slot, the addresses
  at +0x58 and +0x6c, and the mode are exposed at the tag-5 preimage
  step. The signature slot includes padding. Digest generation, recovery
  and withdrawal tracking are outside the tested prefix.
* At 0x3c3f420 a zero payload byte +0x29 returns without a write.
  Otherwise 0x454770 holds binary64 durations 31,557,600 and 300
  seconds. Modes 1 and 2 choose the shorter duration. Addition failure
  uses 0x4679d0, the last calendar instant. The entry calls at
  0x3c3f573 and 0x3c3f57b find or create the original user's row in
  staking +0x228. The stores at 0x3c3f584 and 0x3c3f58b replace the
  twelve bytes at value +8. The existing balance remains intact.
* The same row is queried by arm 11 since 0xd88 + 0x228 = 0xfb0.
  Payload +0x3d zero calls 0x2c78640 with the peer at +0x28 first
  and original caller second. Presence of the peer key suffices.
  On success 0x64e7f20 resolves to 0x469fa60. Nonzero mode reverses
  the pair and reaches 0x469fe90 through 0x64e7a80 without the first
  lookup. Both paths use +0x40a0. This connects the previously traced
  [link state operation](../RE-010-node115-link-staking-source/README.md)
  to the central wrapper. The Rust model preserves the distinct reasons
  carried by 0x16f and both relationship writes.

The tests enforce caller versus alias, a zero-valued newly created row,
missing and repeated requests, reversed finalization, truncation, epoch
rollover, clock saturation, nonzero flags, validator-key last-byte
sensitivity and the inclusive upper bound on the withdrawal word.
The model uses detached valid values. ABI layout of collections,
allocation failures, unwind, linked callees, native execution and
component equivalence remain outside these comparisons.

## Offline reproduction

Use Python 3.14.10, Capstone 5.0.7, patch and Rust 1.95.0. Run from
the repository root with the cached dependencies.

```sh
e=research/work-items/RE-010-node115-staking-handlers
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
export PYTHONDONTWRITEBYTECODE=1
python3 research/work-items/RE-010-node115-link-staking-source/verify.py
python3 "$e/paths.py"
python3 "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -m unittest -v tests.test_link_staking_action_decode_115 tests.test_link_staking_path_115
for crate in action-dispatch node115-staking node115-link-staking-state exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --release
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

The receipts show 35 link Python checks, 70 dispatch tests per profile,
strict Clippy, 44 staking, four link-state, 42 exchange and ten rebuilt
node tests. Checkout prefixes are removed. No captured binary, keys,
public network or chain action was used for execution.

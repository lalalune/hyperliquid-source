# RE-010 · Validator reference prices, arm 24

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Offline static
analysis. Scope covers src/action-dispatch/src/reference_oracle{,/prices}.rs,
tests/handler_admission{,/reference_prices}.rs, the existing
node115-price-list-retain dependency and its three consumer lock updates.

## From the switch to the price maps

* The relative cell at 0x609f00 + 24 × 4 reaches 0x2bdac69.
  0x2bdac79 calls 0x2c04e30. The wrapper calls 0x2bf1e90 at
  0x2c05178 with the original signer. See RE-010-node115-validator-dispatch
  for membership, time, scalar and input count checks. 0x2bf21c3 and
  0x2bf22a9 insert the optional six-decimal prices under (0,0) and
  (0,1). 0x2bf2428 enters 0x2c506f0, which resolves both maps at
  0x4528e00 and at 0x2c507c5 calls 0x2c509b0.
* The selected book is in exchange +0x3ac8, stride 512, indexed by
  clearinghouse +0x50. At 0x2c50a49 both maps lose entries in book
  +0x168. 0x3ce8df0 and 0x454f190 handle the ring (compare at
  0x454f231), 0x3877e35 and 0x3877f17 the tree. The +0x258 mapping
  then replaces **only** the first map. 0x2c50c1d removes the supplied
  value even when there is no usable replacement.
* 0x22f6860 reads the first signed keys of the two sides from spot
  rows (exchange +0x3ae0, stride 288, sides starting at +0xa8).
  Both unsigned magnitudes must be nonzero. 0x2c50c6e computes the
  floor mean with AND and shifted XOR before binary64 conversion. The
  divisor at 0x5ed748 is indexed by +0x49 minus +0x48. All 256 values
  match successive multiplication by ten. 0x5c43c60 converts to decimal
  and 0x2c50e82 inserts on success.
* With +0x378 different from the signed minimum and +0x408 equal to
  that minimum plus one the handler returns 0x156. Otherwise
  0x2c50fa8 calls 0x366d200 via 0x64e7ca8. 0x3dbda80 and 0x3dcc920
  select kinds 0 and 2 for 0x366c160. 0x3be28a0 scales by six minus
  size decimals with ties to even. Zero or conversion error uses 0xad
  and omits the entry. The format path through 0x46de430 and 0x46ef710
  reaches 0x46f2b1a, with the message at 0x7dcd27.
* 0x366d40f calls 0x4479c90 for marks. At this stage a callback supplies
  its results. The three lists use vector order and base 10,000 × DEX.
  Only missing Spot and Mark prices produce a missing-price message,
  in that order, except keys in +0x4c8. See 0x43af28, 0x35c2d20,
  0x3d66320 and 0x46f3b70 for format and asset mapping.

## Retention, submission and return

* 0x2bf2566 calls 0x447ab80. 0x366ce20 filters Spot, Mark, ExternalPerp
  in order. 0x3d987f0 and 0x447c620 use stored size (+0xf0) plus book
  total (+0x118). Reuse the independently implemented price-list and
  open-interest checks. The paired warnings and diagnostic requests
  are separate outputs.
* Unless +0x378 is the signed minimum, 0x44810d0 calls 0x37c0fd0.
  This sum uses **only stored size** times retained mark, falling
  back to +0x20 of the corresponding 96-byte row at +0x150. Invalid
  signed price or checked arithmetic failure clears all remaining
  marks. Otherwise compare the truncated product of the binary64 sum
  and 0.1 to +0x478. Strict excess emits 0x44caf1 with both amounts
  divided by one million, then clears the marks. Both clears emit
  per-mark missing messages (0x366cc80).
* 0x2cf9c20 extends the scalar map under (1,kind,asset). 0x366f430
  visits each key. 0x3cd31a0 and 0x3f189f0 select an existing row or
  0x36738e0 initializes a 3,000 ms period, initial bucket
  max(epoch milliseconds, 31,536,000,000) / 3,000 and zero final word.
  0x366f832 calls 0x3ce27c0 to store time and price for the original
  signer. 0x366f8cd records the cooldown even on an empty write.
  0x2bf26ef calls 0x2a8aa70 for the saturating debit based on the
  original counts. The returned vector of 24-byte strings travels
  through +0x50 to the tag-12 reply.

## Replay

```sh
e=research/work-items/RE-010-node115-reference-prices
python3 -B "$e/verify.py"
python3 -B research/work-items/RE-010-node115-validator-dispatch/paths.py
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission reference_prices::
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
for c in node115-price-list-retain node115-open-interest-cap l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Python 3.14, Capstone 5.0.7. Checked 59 complete FDE decodes and hashes,
2,887 individually mutated instructions, one switch cell, 18 relative
slots and 21 data controls. Rust 1.95.0. Seven focused synthetic cases,
strict Clippy, 184 dispatch tests per profile, then 3, 9, 8, 66, 77 and
10 tests passed. Logs abbreviate local paths. No captured program ran.

Assume a coherent market snapshot and diagnostic sinks preserving state.
The host projects ring and tree contents in logical order. Bad table
references stop safely. These tests isolate conversion and retention by
supplying controlled marks. Calculation inside 0x4479c90, diagnostic
side effects, native storage, panic paths and exact bytes remain open
in this packet. No milestone change.

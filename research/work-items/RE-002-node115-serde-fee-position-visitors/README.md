# RE-002 · Serde visitors for FeeTrial and Position

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope and results

This extends the [numeric reader comparison](../RE-002-node115-rmp-fee-position-numbers/)
to 25 Serde visitor functions reached through several caller paths.
The table counts only the visitors in [comparison.json](comparison.json).

| Evidence | Functions | Earlier raw agreements | New raw agreements |
|---|---|---|---|
| HSE2 and HSE3 | 22 | 2,155 | 2,209 |
| Additional FeeTrial FDEs | 3 | — | 299 |
| All visitors | 25 | — | 2,508 of 2,982 |

Twenty mismatches in HSE3 each gain one byte. Two 125-byte
`Position` methods had been compared to `visit_unit`. The caller
and the compiler identify them as `visit_bytes` and `visit_str`,
gaining 17 bytes apiece. HSE3 also used a borrowed-string candidate
for two FeeTrial methods. Retain the earlier names and scores in all
22 records. The Rust names identify compiler witnesses. Aliases with
identical behavior can share code.

All 2,482 non-field bytes match. Every compiler field retains its
zero placeholder. The 125 references are unresolved for linked
equality. No visitor matches the entire linked function. The probe
does not claim application behavior, data, helper or caller credit.

## Caller and data checks

For each of 19 compiler methods, the comparison covers all equal-length
.text FDEs. Each score pair gives the raw byte agreement and count
of differences outside fields. The target guided the search.

* The numeric reader evidence identifies the FeeTrial visits by their
  resolved number-dispatch edges. The byte, string and extension paths
  use the direct calls in the three FeeTrial inner readers. In particular
  the 5,212-byte caller at `0x48c18d0` calls the additional methods
  `0x54550c0`, `0x5458240` and `0x545cda0`.
* The 5,499-byte Position caller at `0x1bb6b90` identifies the three
  corresponding error methods. The separate
  [Perp and Position tuple visitor](../RE-008-alt-exchange-book-multi/)
  at `0x18224d0` calls the Position byte method `0x2d1b1a0` at
  operand 212. Other copies of that byte method are outside this packet.
* Each method has the corresponding Expected table and formatter,
  Unexpected formatter, Expected display helper, invalid-type message
  and rmp-serde custom-error helper. The verifier checks all five
  operands, 11 helper bodies and 18 peer comparisons. Corrupting any
  one of the 125 references still qualifies under the instruction
  comparison alone and fails the separate destination check.
* The two prior numeric readers and the previously unmatched larger
  inner callers retain their original status.

## Replay

The [offline log](offline.log) records the two independent compiler
outputs used by the earlier reader packet. The verifier replays those
readers before comparing the visitors. Neither executable runs.
[Serde](SERDE-LICENSE-MIT) and [rmp-serde](RMP-SERDE-LICENSE-MIT)
retain their upstream licenses.

```sh
set -e
p=research/work-items/RE-002-node115-serde-fee-position-visitors
source_packet=research/work-items/RE-002-node115-rmp-fee-position-numbers
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
for i in 1 2
do
  cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu \
    --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$PWD/src/node-runtime/vendor\"" \
    --manifest-path "$source_packet/probe/Cargo.toml" --target-dir "$tmp/build-$i" --bin rmp_fee_trials -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/x86_64-unknown-linux-gnu/release/deps"
done
```

# RE-002 · Numeric readers for FeeTrial and Position

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope and results

The [Rust probe](probe/src/lib.rs) calls the vendored rmp-serde 1.3.0
reader for two Serde record visitors. Both unmodified compiler
`any_num` functions are 713 bytes. Each one matches all 649 bytes
outside its compiler relocations for exactly one of the 44 .text FDEs
of that length. The node informed the type searches. These are
observed matches. The [comparison](comparison.json) preserves the full
set of scores as pairs of raw agreements and non-field differences,
the crossed types, prior failures and destinations.

| #115 start | HSE3 record | Visitor | Prior mismatches | Raw agreements |
|---|---|---|---|---|
| `0x342c8a0` | 193 | FeeTrial | 483, 558 | 661 → 663 |
| `0x343f2f0` | 194 | Position | 484, 559 | 661 → 663 |

Both prior pairs are stores to the error result. The new compiler emits
the zero date at offset 64 and the discriminant 2 at offset zero
respectively. All 32 unresolved operands remain zero as emitted.
In total, 1,326 of 1,426 raw bytes match, including coincidental zeros.
No linked equality, first-party equivalence or whole-node coverage follows.

## Independent checks

Each native marker dispatch table has 33 destinations that match
the Rust jump-table addends. Both short reads use the same 27-byte
error message. All 28 numeric call sites lead to corresponding complete
visitor bodies and matching formatter table roles. The two distinct
formatter literals are `struct FeeTrial` and `struct Position`.
The formatters would be ambiguous from their instructions alone.

Three native callers of each reader retain the corresponding GOT
edge, field names and quantity or date literals. The three FeeTrial
callers write two 32-byte maps followed by a four-byte date. This
differs from the optional map fields in the
[earlier exchange harness](../RE-008-alt-exchange-book-rmp/harness/l/src/exch.rs).
The first two-field optional-map probe gave a 715-byte reader.
The probe here uses inline four-word maps. Position uses the earlier
field aliases and simplified scalar wrappers. Default values and
application behavior remain hypotheses. The native callers have 5,212
and 5,499 bytes. The probe callers have 5,636 and 6,136 bytes.
No caller, helper, formatter, table or data bytes receive credit.

## Replay

The [offline log](offline.log) records two isolated, locked builds.
[Serde](SERDE-LICENSE-MIT) and [rmp-serde](RMP-SERDE-LICENSE-MIT)
retain their upstream licenses. The verifier rejects 1,298 individual
corruptions, 32 missing operands, four shifted extents and two crossed
types. No binary runs.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-fee-position-numbers
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
for i in 1 2
do
  cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu \
    --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$PWD/src/node-runtime/vendor\"" \
    --manifest-path "$p/probe/Cargo.toml" --target-dir "$tmp/build-$i" --bin rmp_fee_trials -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/x86_64-unknown-linux-gnu/release/deps"
done
```

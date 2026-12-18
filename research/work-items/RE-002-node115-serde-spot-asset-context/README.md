# RE-002 · #11389 · Typed JSON spot asset context entry

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 648-byte .text FDE 0x2ebb420..0x2ebb6a8 is a specialization of
`serde_core::ser::SerializeMap::serialize_entry` for a string key
and a vector of spot asset contexts. [typed.rs](typed.rs) supplies
a structural projection. The Rust names describe roles inferred
from the #115 keys, layout and callers.

| Source | Raw bytes equal | Equal outside compiler RELA |
| --- | ---: | ---: |
| [HSE2 record 474](../RE-002-i3929-harness-same-extent-wave2/) | 600 | 589/596 |
| [Earlier sibling](../RE-002-node115-partial-sibling-bodies-02/) | 607 | 596/596 |
| Owned coin projection | 607 | 596/596 |
| Borrowed coin projection | 588 | 577/596 |

This replaces the sibling attribution with an independent Rust object.
It adds no equal bytes. All 13 four-byte operands remain unresolved.
[bodies.bin](bodies.bin) stores the original STT_FUNC section with
zeros in the compiler fields. The caller, record and helpers receive no
credit here.

## Distinguishing the two matches

Only 0x2ebb420 and 0x5099cd0 pass literal comparison among 69 complete
648-byte FDEs. The latter uses [the staking record probe](../RE-008-node115-staking-record-writers/)
at archive offset 18,227. The distinct Rust symbol in this packet gives
the same bytes before linking but identifies its value type and record
serializer. Their native destinations differ at twelve of thirteen
operands. Only the panic slot agrees.

* At 0x2f16040 the caller loads `spotAssetCtxs` and tail-jumps to
  0x2ebb420. The compiler caller loads the same 13-byte key and
  tail-jumps to the typed vector entry.
* At offsets 221 and 295 the entry calls the 496-byte record writer
  at 0x2ed7f30. Its body and seven directly loaded key literals agree
  with [serialization Wave 4](../RE-001-node115-first-party-serialize-wave4-census/).
  The eighth key, `coin`, comes through 0x2ed8fc0. The compiler record
  has the same key order, optional middle price and 88-byte stride.
  The two calls from 0x5099cd0 reach the 401-byte
  OrderAuxEvent writer at 0x51ccfc0. The verifier keeps both records.
* At offset 103 the native and compiler entries use the escaping helper.
  All seven reserve edges reach the same growth helper. The panic
  message, source filename suffix, line 641 and column 42 are checked.
  The full source path differs. The probe uses serde_json 1.0.154
  and serde_core 1.0.229 from the historical Wave 13 build. It makes
  no claim that this version combination uniquely identifies the node.
* A separate projection with a borrowed string changes the stride and
  fails 19 entry literals plus six record literals. The caller alone
  passes in both projections. Both results are kept in
  [comparison.json](comparison.json), with all equal-length scores,
  original comparisons and typed edge checks.
* All ten supporting caller, record, field and helper functions agree on
  their non-relocation bytes. The binary64 quantity routine at 0x2edf980
  calls [the ten-place formatter](../RE-015-node115-delegator-summary-json/)
  at 0x44a61d0. The projected formatter is only 283 bytes compared
  with 322 in the node and remains open. Code equivalence of downstream
  formatting, unwinding, data and complete wire behavior remains open.

Every literal flip, omitted relocation and shifted boundary fails the
comparison. Every changed target displacement demonstrates how a
literal-only check can miss a changed reference. The typed probe retains
separate compiler call targets and independently checks 32 native edges.

## Offline replay

The probe uses Rust 1.95.0, the locked Wave 13 dependency build, release
optimization, overflow checks, ThinLTO and jemalloc. The auxiliary
structures induce other serialization uses in the same compilation.
The linker hook saves objects only. No executable is run. The licensed
upstream crates retain their terms. [Offline results](offline.log)
cover two clean probe roots and 20 identical captured objects.

```bash
set -eu
p=research/work-items/RE-002-node115-serde-spot-asset-context
w=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness
d="$(mktemp -d)"
for copy in a b; do
    CARGO_TARGET_DIR="$d/wave-$copy" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$w/Cargo.toml"
    python3 -B "$p/build.py" --wave-release "$d/wave-$copy/x86_64-unknown-linux-gnu/release" --out "$d/$copy"
    python3 -B "$p/rebuild.py" --objects "$d/$copy"
done
diff -rq "$d/a/owned/objects" "$d/b/owned/objects"
diff -rq "$d/a/borrowed/objects" "$d/b/borrowed/objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

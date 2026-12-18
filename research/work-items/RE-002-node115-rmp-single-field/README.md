# RE-002 · #3929 · One-character MessagePack field

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [third same-extent census](../RE-002-i3929-harness-same-extent-wave3/)
has a two-character key specialization at record 151. At offset 37 in
the complete 138-byte .text FDE 0x2e47250 the native key length is one.
[The typed probe](order.rs) compiles the one-character u64 specialization
of rmp-serde 1.3.0's SerializeStruct::serialize_field via serde 1.0.229
and rmp 0.8.14. The original 129/138 comparison and compiler hash are
preserved in [comparison.json](comparison.json).

The new STT_FUNC agrees on 130/138 bytes directly and 130/130 outside
compiler RELA. The PLT32 calls at offsets 51 and 73 remain zero in the
unmodified object section. They reach write_str at 0x25e8750 and
write_uint at 0x25e9c70 in the native image. The verifier checks the
same two compiler symbols, their whole literal bodies and their raw
hashes from [the original RMP evidence](../RE-002-node115-rmp-encode-link/).
All 170 equal-length FDEs are scored. Only 0x2e47250 qualifies.
The result leaves eight bytes unresolved.

## Caller and negative controls

* The 597-byte caller at 0x2d28220 loads a u64 at byte offset 56 of its
  input, references the one-byte key E and calls the field writer at
  operand offset 468. All 19 compiler fields are checked, including
  five local keys. The direct comparisons for the caller and helpers
  earn no additional credit.
* The TwapState projection uses record layout and order from the
  [orderbook evidence](../RE-006-node115-orderbook-fde-wave4/).
  Wrapped asset, direction and size plus a common default predicate
  reproduce the 1,101-byte TwapSpec helper at 0x2e47ca0 outside its
  relocations. The simple scalar projection yields 948 bytes and
  remains a failed control. Both give the same field writer. The
  projections make no claim about original application type names.
* The hex and time approximations differ at 558/398 and 283/337 bytes.
  Those edges remain unverified beyond call shape and destination.
  The probe also instantiates a size record and the Wave 20 serialization
  matrix for compiler context. They have no byte credit.
* Flipping each of the 130 literal bytes, omitting either field or
  shifting the start by one byte in either direction prevents a match.
  Mutating either target displacement preserves literal equality but
  fails the independent call-destination check.

## Offline replay

Two independent locked Wave 13 builds and two clean probe roots yield
the same 44 captured objects. The linker hook only copies compiler
output. The probe and captured node are never executed. The probe
imports the repository's hex helpers and serialization matrix at pinned
hashes. The upstream Rust dependencies keep their original licenses.
[Offline results](offline.log) include both replays.

```bash
set -eu
p=research/work-items/RE-002-node115-rmp-single-field
w=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness
d="$(mktemp -d)"
for copy in a b; do
    CARGO_TARGET_DIR="$d/wave-$copy" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$w/Cargo.toml"
    python3 -B "$p/build.py" --wave-release "$d/wave-$copy/x86_64-unknown-linux-gnu/release" --out "$d/$copy"
    python3 -B "$p/rebuild.py" --objects "$d/$copy"
done
diff -rq "$d/a/record/objects" "$d/b/record/objects"
diff -rq "$d/a/simple/objects" "$d/b/simple/objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

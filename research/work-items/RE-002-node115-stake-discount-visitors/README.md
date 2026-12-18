# RE-002 · #3929 · StakeDiscount vector readers

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [third same-extent census](../RE-002-i3929-harness-same-extent-wave3/)
misses two literals at offsets 156 and 162 in each of two Serde vector
visitors. The native instructions pass a 13-byte name and a table of four
accepted keys. The prior candidate passes lengths 6 and 2. Both old
comparisons and their exact evidence indices remain in
[comparison.json](comparison.json).

| Region | Sequence caller | Visitor | Record reader | Prior raw | Current raw |
| --- | --- | --- | --- | ---: | ---: |
| First | 0x1e35890 | 0x267b950 | 0x1ebee30 | 318 | 320 |
| Second | 0x3fd1b10 | 0x38a4d10 | 0x4027ad0 | 320 | 322 |
| Third | 0x525e280 | 0x58cc2e0 | 0x5266fc0 | | 325 |

Each visitor spans a 352-byte .text FDE. The three independent compiler
sections match 967/1,056 bytes directly and all 960 bytes outside their
24 four-byte compiler relocations. The body archive keeps every original
operand. All 24 link decisions remain open. No visitor is raw exact.

## Identity checks

* At caller offset 193 a direct call reaches the visitor. At visitor
  offsets 61 and 68 its name and field table refer to `StakeDiscount`,
  `boms`, `boms_staked`, `bps_of_max_supply_staked` and `discount`.
  The native dynamic relocations and compiler ABS64 references reproduce
  all four strings in this order. The two aliases agree with the
  [typed record readers](../RE-002-node115-elf-json-struct-readers/).
* Each region has a separate Rust crate in one ThinLTO compilation.
  [typed.rs](typed.rs) supplies the same two newtype-wrapped floating point
  fields as the independent record reader. Extra uses of number and
  ignored-value readers keep shared routines out of line. The middle
  region has extra by-value users of the IO error drop. The other two
  retain its pointer form. The auxiliary types only influence compilation.
* The machine code for the three visitors is identical before linking.
  The verifier checks three distinct objects and mangled symbols. Each
  compiler caller targets its own visitor, and each visitor targets its
  own typed record reader. The whole callers, lookahead methods, readers
  and vector growth methods agree with the corresponding native FDEs on
  every non-relocation byte. The other edges check the deallocator and
  unwind import. All twelve support comparisons stay outside byte credit.
* Each of the three compiler methods passes literal comparison at exactly
  three of 107 equal-length FDEs. The scores for every candidate are in
  address order. Interchanging first and third leaves both caller and
  reader literals compatible. Their names identify the native regions by
  address order only. Crossing either region with the middle fails on
  both caller length (514 versus 565) and reader length (2,000 versus
  2,082) in either direction. The original application crate graph and
  individual helper link targets remain unknown.
* The verifier flips each literal, omits each relocation once and tests
  both one-byte shifts. It also alters each operand separately to show
  why a literal comparison alone cannot identify a destination.

## Offline replay

The two offline builds use separate rustc output roots and reuse one
locked [Wave 3 matrix](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
release. All 36 saved objects agree byte for byte. The probe uses
serde_core 1.0.229 and serde_json 1.0.154 under their upstream terms.
The linker hook saves only compiler objects. No captured code runs.
[Offline results](offline.log) cover both compilations.

```bash
set -eu
p=research/work-items/RE-002-node115-stake-discount-visitors
w=research/work-items/RE-002-node115-thinlto-wave3-census/w3_matrix
d="$(mktemp -d)"
CARGO_TARGET_DIR="$d/wave" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$w/Cargo.toml"
for copy in a b; do
    python3 -B "$p/build.py" --wave-release "$d/wave/x86_64-unknown-linux-gnu/release" --out "$d/$copy"
    python3 -B "$p/rebuild.py" --objects "$d/$copy/objects"
done
diff -rq "$d/a/objects" "$d/b/objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

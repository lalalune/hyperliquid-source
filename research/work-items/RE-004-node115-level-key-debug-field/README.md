# RE-004 #3908 LevelKey field Debug: <&NonZero<i64> as Debug>::fmt

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- 0x25ead20 and 0x50d8ba0 (180 B each) are called twice each by the
  registered orderbook windows 0x241e7a0 and 0x51ad1c0, `<&LevelKey as
  Debug>::fmt` (type name LevelKey at 0x4595f0), for the one tuple field.
- Each loads the field through two pointers, copies the i64 value to the
  stack and, unless a {:x?}/{:X?} flag is set (Formatter flags +0x10, bits
  0x2000000 and 0x4000000), calls `<i64 as Display>::fmt` 0x1689590
  (v0 type x = i64) through the GOT. The hex paths use the digit tables
  0x455d40 and 0x450b60 and the "0x" prefix at 0x4790cd, then call
  `Formatter::pad_integral` 0x167e9d0 through the GOT.

## Source and result

src/main.rs: `#[derive(Debug)] pub struct LevelKey(pub NonZeroI64)`, built
by cargo, Rust 1.95.0, release, ThinLTO, overflow checks, 16 codegen units.
`NonZero::fmt` formats `self.get()`, a temporary, which explains the copy
and the non-tail call.

| Window | Bytes | Raw-equal | Caller |
|---|---:|---:|---|
| 0x25ead20 | 180 | 160 | 0x241e7a0 |
| 0x50d8ba0 | 180 | 160 | 0x51ad1c0 |

2 windows, 360 bytes, 320 raw-equal. Every byte outside the five relocation
fields is equal (byte_progress.compare, relocation qualified). The two GOT
fields resolve to the two std functions named by the relocations; the three
data fields point at the bytes listed above (fmt.py checks both). Both
windows reuse one compiled body. The same build also reproduces the two
296-byte callers; those windows are already registered and are not counted
here.

Controls (offline.log): a u64 field gives a 421-byte function (Display
inlined), an i64 field gives 164 bytes (tail call to Display without the
copy). The 0 in those lines is an undefined-symbol row of nm.

## Interpretation and ownership

This is a core generic instantiated in the orderbook crate, so it is tagged
foundation / rust-core. The field type is inferred: NonZeroI64 is the
simplest type whose Debug produces these bytes; any newtype whose Debug
formats a copied i64 the same way would also fit.

## Replay

From the repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone
and pyelftools:

    p=research/work-items/RE-004-node115-level-key-debug-field
    (cd $p && sha256sum -c MANIFEST.sha256)
    T=$(mktemp -d)
    (cd $p && CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked)
    python3 $p/fmt.py --verify --rebuild $T/release/deps
    python3 tools/run_tests.py --only tests/test_assets_level_key_debug_field_115.py

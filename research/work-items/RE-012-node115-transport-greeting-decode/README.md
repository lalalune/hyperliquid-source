# RE-012 · TCP greeting decoder · Issue #3911

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bead4f60e0581fde89b9a9755788054ed6a539f7`. Component `transport`.
Can separate enum decoders and the little-endian slice specialization
account for the full extent of the listener's greeting decoder?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers two Rust 1.95.0 ThinLTO builds, the net-utils tests, typed TCP tests, the specialization comparison and Python corruption checks.
- Proof of change: The [original candidate](../RE-012-node115-async-greeting/records.json) measured 350 bytes. The [new object](rebuilt.hex) spans 414 bytes, the full target FDE. [Records](records.json) retain the 34 unmasked differences. Both raw-equal and normalized-only counts are zero for this one unmatched window.
- Runtime logs: [Static comparison and test output](offline.log). No captured executable ran.

All addresses are ELF VAs. The three calls at `0x27000fc`, `0x2700195`
and `0x27003df` lead to `0x2ce1590..0x2ce172e` (FDE at `0xd8c42c`).
The bool byte is checked against 2 at `0x2ce15df`. The two calls at
`0x2ce15ef` and `0x2ce1662` reach `0x2cd79c0`. Success tag 18 permits
the group checks against 0 and 1 and the ID check against 0. At
`0x2ce1631` the first error path loads one byte then a word of payload.
The second path at `0x2ce1698` spills a byte and a word to the stack.
The separate enum implementations in
[net-utils](../../../src/net-utils/src/gossip/greeting/decode.rs)
reproduce this distinction. Original Rust structure remains inferred.

The comparison uses those same implementations and net-utils types,
the shared fork's DecodeError, IntegerType and allowed ranges, and the
[RE-005 scalar probe](../RE-005-node115-bincode-fork-cross-cgu-identity/verify.py)
adapted in [scalar.rs](src/scalar.rs). The probe specializes to a slice
with an optional limit and little-endian varints. It allows inlining the
byte reader. The ordinary runtime-configurable decoder still gave 389
bytes in the eight-unit async driver after separating the enums.
The probe test checks identical results, remaining input and charges
for 15,360 combinations of field, marker, tail length and budget.

Only the two PLT32 fields at offsets 96 and 211 and four PC32 fields at
243, 252, 352 and 364 are masked, all four bytes with addend -4.
The two names and two 16-byte range records agree with target data.
The object has 356/414 equal bytes, 356/390 outside relocation fields.
Register choices starting at offset 102 and store ordering from 368 in
the first error path differ. The specialized u32 helper spans 177 bytes
versus 243. No helper identity, independent placement, unwind equivalence,
complete transport denominator or gate change is claimed. Next isolate
the first error's store order across compiler inlining boundaries.

## Reproduce

From the repository root with the locked dependencies cached, Python
3.12.3, GNU objdump and rustc 1.95.0 (59807616e 2026-04-14). The probe
uses edition 2021, opt-level 3, ThinLTO, checked overflow and tikv-jemallocator
0.6.0. The dependency crates retain their own manifest editions.

```sh
P=research/work-items/RE-012-node115-transport-greeting-decode
(cd "$P" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --no-show-raw-insn --start-address=0x2ce1590 --stop-address=0x2ce172e artifacts/node/115/hl-node
for d in build independent; do
  export CARGO_TARGET_DIR="$PWD/work/transport3911/$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --manifest-path "$P/Cargo.toml" -- -Ccodegen-units=1
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-client --test tcp_typed
python3 -B -m unittest -v tests.test_transport_greeting_decode_115
```

The recorded object symbols come from the offline build on `61a87d112`.
The Cargo path change for `node115-owned-cstring` in `e3b40e914` changed
the Rust symbol hashes on replay. The verifier checks the full mangled
name except for its terminal 16 hexadecimal hash digits. It still checks
all code bytes, relocation fields and comparison results. No additional
byte mask is applied.

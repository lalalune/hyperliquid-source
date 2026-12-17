# RE-008 · #3926 · Recover the #115 consensus liner abbreviation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d130b4bb6a8e8bbfc70ddbb49c22e1b7416d3cff`. The [existing static
analysis](../RE-001-node115-consensus-liner-abbreviation/README.md)
identified a UTF-8 selector without compiled Rust. This packet compares
the whole 375-byte FDE, ELF VA 0x4ec7ff0..0x4ec8167.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and the Linux
rustc 1.95.0 distribution (59807616e with LLVM 22.1.2).

```bash
D=research/work-items/RE-008-node115-consensus-identity-batch-3
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) covers the object comparisons,
test cases and crate suite. The initial Unicode matrix included a 20-byte
input but expected formatting. The corrected matrix starts at 21 bytes,
with 20 tested explicitly on the bypass path.

Proof of change: [Rust source](../../../src/node115-consensus/src/liner.rs)
returns the same allocation below 21 bytes or without an exact lowercase
0x prefix. The new tests cover non-hex content and 400 combinations of
widths and placements using an independent char_indices oracle.

Runtime logs: [Captured comparisons](records.json), [rebuilt section](rebuilt.hex)
and [verification log](validation.txt). No execution of the target or of
the allocator comparison object.

## Binary observations and build

The [verifier](verify.py) rechecks direct callers 0x4ec7d2b and 0x543d8e8.
Signed byte checks at 0x4ec802d..0x4ec80a1 search backward from byte six
and forward from four bytes before the end. Slicing failures reference
node/src/consensus/liner.rs, line 269 columns 33 and 50. Temporary source
staging preserves that path and inserts leading newlines for the observed
line number. The literal at 0x435d5c matches the six-byte two-argument
formatter descriptor emitted for the two dots.

The [object-only allocator binding](allocator.rs) uses jemalloc's size and
log2 alignment ABI. Byte allocations request flag zero. See the [sysroot
census](../RE-002-node115-sysroot-residual-census/README.md) for the
sdallocx identification at 0x635de30. No allocator change enters the crate.
The comparison uses the [batch 1 compiler](../RE-008-node115-consensus-identity-batch-1/compile.py)
in baseline mode. Ordinary lowering left two unmasked differences at
offsets 185 and 187, a signed comparison against -64 versus -65 with
corresponding branch polarity. The packet-local [layout step](layout.py)
moves conditional guards with an invoke edge after a shared continuation
in LLVM block order. The pass reads no node bytes and leaves all instructions,
edges and predicates in the IR unchanged. LLVM verifies the result. Both
original and scheduled builds reproduce across fresh directories.

## Results and limitations

One relocation-qualified FDE, 340/375 raw bytes, 339/339 outside the nine
four-byte PC32, GOTPCRELX and PLT32 fields. S + A - P predicts all 375
bytes at recorded placements. Mutation checks change the length predicate,
boundary comparison and every displacement separately. The prior 19-byte
Display callback is dependency-owned. Its separate object uses a different
register order here. Its slot and size agree. No helper credit, original
build attribution, whole-ELF or gate claim. The next uncovered closure
entry by size is 0x4fbbdc0 in the RPC references.

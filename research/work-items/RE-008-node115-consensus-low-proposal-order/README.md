# RE-008 #3926 · Linked proposal ordering at 0x26d3cc0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT harness. Source reference b3527fd3e3. The original
[proposal sort analysis](../RE-008-node115-hotstuff-vote-and-qc/proposal-sort-26d3cc0/README.md)
had an unregistered rlib comparison. This packet links the existing
`src/node115-consensus/src/voting/proposal_order.rs` with the vendored
allocator and verifies the unwind program and final linked symbol. The entry
is attributed to rust-core as dependency code. No first-party or gate increase.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) retains the raw .eh_frame records,
caller observations, source hashes and comparison. [rebuilt.hex](rebuilt.hex)
contains only the independently built Rust symbol.

Test results: [offline.log](offline.log) covers two clean builds, a signedness
control, 324 single-byte mutations, dispatch and CFI corruption checks and a
Rust test with equal-key payloads. Captured code was never run.

Runtime logs: [static comparison and offline tests](offline.log).

The caller at ELF VA 0x2e13ea0 compares the survivor count with 2 and 21.
For 2 through 20 the direct call at 0x2e152cb supplies prefix length 1.
The leaf sorts 64-byte rows by signed +48, then unsigned +52 and +56.
A tie leaves the earlier row first. The unsigned-primary build has the
same extent and a different digest.

All 324 bytes at [0x26d3cc0,0x26d3e04) match the complete linked symbol
including the final ud2. No .text masks or relocations. All conditional
and unconditional jumps stay within the leaf. The CIE bytes, FDE length,
range, augmentation, unwind instructions and padding agree. The two
layout-dependent FDE fields at +4 and +8 are decoded separately on each side
to verify the CIE reference and signed PC-relative function start. No LSDA.
The caller, 21+ sort arm, neighboring functions and global unwind tables
are outside this comparison. Next check the candidate key construction
before dispatch.

## Reproduce

Use Python 3, GNU binutils, Rust 1.95.0 and the native C build prerequisites
for vendored tikv-jemallocator 0.6.0. The edition 2021 release profile has
ThinLTO, 16 codegen units, checked overflow and opt-level 3. The verifier
uses the preceding certificate packet's ELF helpers. Run from repository root.

```sh
p=research/work-items/RE-008-node115-consensus-low-proposal-order
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --rebuild
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/proposal-test" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -m unittest discover -s tests -p test_consensus_low_proposal_order_115.py -v
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

An isolated source tree used the same relative packet layout and vendored
dependencies. Absolute paths can change the Rust symbol hash suffix across
checkouts. The log retains the full names, while records.json identifies the
unique insertion sort symbol by its mangled prefix. No instruction or operand
is ignored on account of this difference.

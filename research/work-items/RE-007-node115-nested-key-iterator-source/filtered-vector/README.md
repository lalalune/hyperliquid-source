# RE-007 #3916 filtered nested vector collectors

Risk allocation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bead4f60e0581fde89b9a9755788054ed6a539f7 supplied the logical
filter and four call sites. This packet compares the complete calling
functions, including the cold paths. It uses a standalone Rust comparison
harness and the assigned crate's real map types.

## Reproduce

From repository root on Linux x86-64 with the locked packages cached,
rustc 1.95.0, Python 3.12.3 and GNU binutils 2.42, run

```bash
set -eo pipefail
d=research/work-items/RE-007-node115-nested-key-iterator-source/filtered-vector
bash "$d/replay.sh" work/filter-build-a | diff - "$d/results.txt"
bash "$d/replay.sh" work/filter-build-b | diff - "$d/results.txt"
cargo test --manifest-path "$d/Cargo.toml" --offline --locked --release --target-dir work/filter-build-a
# Negative build in a separate directory
cargo rustc --manifest-path "$d/Cargo.toml" --offline --locked --release --target-dir work/filter-default -- -Csave-temps
nm -SC work/filter-default/release/deps/filter_collect-*.filter_collect.*rcgu.o | grep collect_rows
```

Use distinct clean output directories for distinct compiler options. Replay
requires exactly one primary object. Only host Rust tests run. The ELF is read
statically. No changes to the production crate's dependencies. The harness
uses tikv-jemallocator 0.6.0 to reproduce the malloc and sized deallocation
calls identified in RE-002-node115-alloc-vector-link. Keeping a byte reserve
caller preserves the shared reserve signature across layouts. These are
comparison choices, without a claim about original build flags or dependency pins.

## Evidence

Change types: non-ui
Test results: Two independent ThinLTO builds gave identical output. Cargo
growth_and_selections passed 16 cases comparing the typed walk with the
previous filtered_keys implementation across 0,1,3,4,5,8,9,17 rows and
two inner representations. This is a consistency check. The independent
target evidence is the complete compiled collector comparison.
Proof of change: The default loop rotation build gives 411 bytes (default.txt).
Disabling header duplication with -Cllvm-args=-rotation-max-header-size=0
gives 369. The same compiler section collector.bin matches 342/369 positions
raw per FDE. Applying only actual ELF relocations gives 369/369 twice.
Runtime logs: results.txt retains complete target and source bytes, tool
versions, raw relocations and hashes. All 738 single-byte low-bit mutations
including operand changes, both wrong walker bindings and both truncations fail.

## Observations and comparison

ELF VA ranges from .eh_frame, exclusive ends. At 0x5b9074c the first poll
calls 0x5acec10. A miss returns capacity 0, pointer 8 and length 0 at
0x5b90829. A hit requests 128 bytes at 0x5b90761, writes the first 32-byte
row, then copies the advanced 0x120-byte iterator at 0x5b907af. The loop
polls that copy at 0x5b907f5 before testing length against capacity. A full
buffer passes additional 1, alignment 8 and stride 32 to 0x5963a10, then
reloads the pointer. Cleanup passes capacity shifted left five to the sized
free slot before resuming unwind. The second body repeats this flow shifted
by 0x11c0 with walker 0x5acf070. See ../filter-cursors for walker evidence.

Controller registration candidates under risk, shared Rust alloc Vec
collection specialization, conservatively classify as dependency context.
Use collector.bin offset 0 length 369 for both, with source and target hashes
in results.txt. The two complete ranges are [0x5b90730,0x5b908a1) and
[0x5b918f0,0x5b91a61). No raw-equal unlinked bodies. Two relocation-qualified
matches, zero unmatched collectors. Four-byte PLT32 fields at 0x1d, 0xc6,
0xee, 0x16d and GOTPCREL at 0x38, 0x81, 0x148, 0x165 all have addend -4.
The checker resolves each as destination minus field VA minus four with no
residual mask. Destinations are observed target bindings, not a prediction
of linker layout. It verifies the two dynamic imports and three RELATIVE
slots. Function roles of internal destinations are inferred from prior
packets, source symbols and call contracts.

## Remaining gaps

The Rust walker is 960 versus 1113 bytes and reserve is 127 versus 142.
Neither gets credit. No claim about deep allocator identity, exception
tables, native cursor interchangeability, production execution or any gate.
Next compare walker tree descent and supplement exhaustion against the two
complete 1113-byte bodies.

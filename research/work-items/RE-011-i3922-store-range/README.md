# RE-011 · #3922 · Complete archive range poll

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1. Can the Rust poll recover the allocation
failure path as well as the successful and cancelled reads?

## Evidence

- Change types: non-ui
- Proof of change: One previously unregistered .eh_frame FDE at ELF VA
  `0x2a0acc0..0x2a0b327` (exclusive end), 1,639 bytes, 1,466 raw equal.
  All 173 differences fall inside 44 four-byte compiler relocations.
  The 124 bytes of exception data at 0x24eafc agree without masks.
- Runtime logs: [Offline replay](offline.log) and [object fields, bindings,
  raw difference positions and data](records.json). Only harness tests ran.
- Test results: Two Rust tests cover underflow, overflow, the last possible
  height, exact, short, long and empty reads, Arc release and worker failure.
  Two compiler variants miss the extent. Seven corruption controls fail
  qualification, including a split memcpy binding and a changed format byte.

## Observations

The fee history and log polls call this body at 0x2a20457 and 0x2a2dc3c.
The state dispatches at +0xf0, +0xc9 and +0xb0 use four entries each at
0x601254, 0x601264 and 0x601274. The first path subtracts the low bound
from the high bound, rejects borrow and a difference of u64::MAX, then
saves the inclusive count at +0xe0. A nonempty byte slice is copied from
the reader at store+0x50 before the atomic reference increment.

The formatter at 0x2a0aefc uses the string evm_archive_block and the
BlockReader::range_query_inclusive suffix. The task starts via 0x2b3daa0.
At 0x2a0b004 an inner tag of 2 suspends the poll with output 0x29.
At 0x2a0b0ec the row count is compared with the saved count. Equal returns
0x28. Mismatch drops rows with stride 0x3e0 through 0x230e6e0, frees the
allocation and returns 9, also used for invalid bounds. Database errors
return 0x27. The allocation failure landing pad at 0x2a0b207 marks the
outer state 2 and resumes unwinding separately from the inner drop path.

## Reconstruction and limits

The MIT harness adapts [the archive reader](../../../src/node115-db/archive-block/async_reader.rs),
the store-projections error layout and the store-block-at verifier from
835e3c5a20. It infers a checked inclusive range followed by an awaited
reader and explicit error mapping. The default ThinLTO build shares the
allocation cleanup and yields 1,623 bytes. Tail duplication at three
instructions yields 1,656. Adding a two-instruction tail merge threshold
reproduces both cleanups. These are comparison settings. The original
build flags and source spelling remain unknown.

Source spacing and path remapping reproduce the four file, line and column
records. The verifier follows the compiler's absolute pointer relocations
and the ELF RELATIVE entries for those records and the string descriptor.
It also compares the entire 38-byte encoded format and all 12 table
targets relative to the poll. PC32, PLT32 and GOTPCREL fields come from
the unlinked object. Two table references have addends 12 and 28, so
their symbol base precedes the effective address by 16 and 32 bytes.
The other addends are −4. The resulting 24 symbol bases map bijectively
to destinations. No linked operands enter the compiler input.

The query, row destructor, private layouts and error variants are models.
Tests inject synthetic results. Out-of-line code, database reads, full
handler behavior and component identity remain unverified. The next
separate question is the permit wait at 0x2a04070.

## Replay

From the repository root with Python 3, pyelftools 0.33 and cached Cargo
dependencies. Rust 1.95.0 uses opt-level 3, ThinLTO, 16 codegen units,
overflow checks and save-temps. The verifier supplies
`-Cllvm-args=-tail-dup-size=3 -tail-merge-size=2` as one argument.

```sh
p=research/work-items/RE-011-i3922-store-range
CARGO_TARGET_DIR="$PWD/work/b/testbuild" cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2a0acc0 --stop-address=0x2a0b327 artifacts/node/115/hl-node
```

# RE-009 / #3910: SST index-value encoder recovery

Component: storage. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
New independently authored MIT implementation:
`src/node115-db/src/block_reader/index_value.rs`, `IndexEntry::append_to`.
No gates or shared registries changed.

## Gap and overlap

The existing [index-value packet](../RE-009-sst-index-value-115/README.md)
implements decoding, including a varint32 first-key length. The
[BlockHandle packet](../RE-001-block-handle-codec-115/README.md) establishes
absolute handles. Neither supplies an index-value encoder in the storage
crate. This increment adds the missing inverse wire operation, including
wrapping signed deltas. The catalogue seed list is empty for this digest;
actual indexed FDE records supply the bounds. The current byte registry has
no window containing `0x61680c0`. This is a semantic recovery, not a new
raw-equal window or a first-party ownership claim for RocksDB dependency code.

## Observations

Addresses are ELF virtual addresses. `observations.json` records three
complete indexed FDEs, hashes, direct CFG transfers and exact instruction
anchors. `encoder.asm` is the compact original objdump output, not inferred
source. No target code was executed or emulated.

- Encoder: `0x61680c0..0x616821b`, 347 bytes. The null previous-handle
  branch at `0x61680ea` reaches the absolute BlockHandle encoder through
  the call at `0x61681f0` to `0x6167d00` (200-byte indexed FDE).
- In delta mode, loads at `0x61680f0` and `0x61680f4` subtract previous
  size from current size in 64-bit registers. Doubling, arithmetic shift
  by 63 and XOR at `0x61680fd..0x6168108` produce zigzag bits. The unsigned
  varint loop shifts by seven and sets continuation bits. Neither handle's
  offset is read on this path. The subtraction wraps; the sign is the high
  bit of the resulting word, not a mathematical unbounded difference.
- The bool in R12B controls the first-key branch at `0x6168156`. The load
  at `0x6168185` passes only the low 32 bits of Slice length to varint32
  encoder `0x61bd410..0x61bd4e9` (217 bytes). The later append uses the
  full 64-bit length from `+0x18` and the data pointer from `+0x10`.
- External transfers in the encoder are fully listed: absolute handle,
  varint32 helper, string append PLT `0x63f0f40`, length-error PLT
  `0x63f0de0`, and stack-check PLT `0x63f0d70`. String append occurs twice
  as calls and once as the final tail jump. The target enforces the C++
  string maximum before appending. The Rust API uses Vec allocation/error
  behavior instead; it does not claim C++ ABI or exception identity.

The decoder's previous-packet observation supplies the integration invariant:
when using a delta, the restored offset is previous offset + previous size + 5,
modulo 2^64. `append_to` deliberately leaves this precondition to its caller,
as the encoder does. The Option first-key representation is an authored API
choice: None omits the field, Some(empty) writes a zero-length field.

## Replay and controls

From the repository root on the authorized Linux checkout:

```sh
make doctor verify >work/worker06/doctor-verify.log 2>&1
bash research/work-items/RE-009-i3910-storage-rebuild-index-encode/check.sh
```

`check.sh` statically authenticates the entire target and three FDEs, verifies
all direct CFG targets and 16 semantic anchors, builds the actual storage
source with Rust 1.95.0 in debug and optimized overflow-checked profiles,
runs two new tests in each profile, runs the existing storage library and
index-value tests offline with at most two Cargo jobs, and builds five source
mutants. All binaries executed by this script are newly source-built tests.

The tests include 12 fixed delta vectors under three first-key settings,
append-prefix preservation, suffix preservation through decoding, five
first-key length boundaries, embedded non-text bytes, absolute handle field
ordering, truncation rejection, sign boundaries and wraparound. They verify
that changing only the current offset has no effect in delta mode. The five
mutants change subtraction to addition, arithmetic to logical sign shift,
zigzag doubling, first-key length presence, or delta to current offset; each
must compile and then fail the tests. The static comparator also rejects
61 single-byte changes across its anchors. These are bounded controls, not
an exhaustive behavior proof.

Tool versions and exact test outcomes are retained in `validation.txt`.
No inventory or literal interpretation changed; `make reproduce` is not
needed. Baseline/final full suite and catalogue are coordinator-owned.

## Limits and next question

No native object-layout, caller coverage, allocator/exception, relocation,
raw compiler-byte, complete database lookup or whole-ELF identity claim is
made. The >4 GiB key-length narrowing is established by instruction widths;
no such allocation is exercised. First-key flag selection remains the
caller's responsibility. The existing decoder is unchanged. A next bounded
step is binding the index-builder caller's choice of previous handle and
first-key flag to this encoder; complete SST writer integration is absent.

Freshness limitation: an explicit `timeout 45 git fetch origin main` returned
124 without diagnostics. The source base above is the inspected checkout;
latest origin/main could not be authenticated by that attempt.

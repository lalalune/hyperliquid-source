# RE-001 / #11358 / #3929: RocksDB prefix-scan row admission

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: storage/data access. New independently authored MIT Rust byte projection
of the row-admission and key-extraction primitive in `0x3d4a1f0..0x3d4a639`.
This is a **partial semantic recovery**, not a complete native-function rebuild.
No completion gate, registered byte window, or numerical reconstruction credit.

## Selection and dependency scope

The base commit is recorded in `records.json`. The clean assigned checkout was
branched from `refs/remotes/coordinator/w13`; no fetch or target execution occurred.
At that base, loading every registry shard found no overlapping window for this
complete 1,097-byte FDE. A focused README/Rust-source search found no dedicated
claim for `3d4a1f0`. This does not exclude unpublished concurrent work. The adjacent
blob functions and previously rebuilt pinned-read wrapper were excluded.

Only this new packet is edited. No existing or manifest-pinned source is changed.
The Rust candidate has no dependencies beyond rustc 1.95.0's standard library;
there is no Cargo graph or lockfile to fabricate. The Python replay uses locally
installed Capstone and pyelftools, with versions in `tools.log`. It does not import
shared repository Python modules, rely on historical Git objects, or pin a mutable
whole catalogue. `records.json` retains only the focused FDE and call/relocation
records actually used. Labels inherited from the registry are attribution leads;
the replay independently verifies their addresses, not original Rust type names.

## Raw observations

`target.hex`, `target.objdump.txt` and `instructions.tsv` retain the complete FDE.
Exporter trailing whitespace is removed; instruction bytes are unchanged.
Coordinates are linked ELF virtual addresses. The replay rechecks the full artifact
hash, section mapping, exact body, actual FDE bytes and its encoded PC/range,
complete instruction decode, and 29 call sites (direct and indirect, not all FFI).

* `0x3d4a211..0x3d4a23f` reads owner pointer/length at +8/+16 and passes two
  slices to concat at `0x44e5db0`. The second slice arrives in RDX/RCX. Its result
  becomes the seek key and comparison prefix. The original owner length stays
  in RBX and is used separately as the field-extraction offset.
* Relocations bind create-read-options, create-iterator, seek, valid, key, value,
  next, destroy-iterator and destroy-read-options to RocksDB C entrypoints.
  The database handle is read through owner+24, then +64.
* Two validity checks precede key acquisition. Either failure, a null key,
  a key shorter than the concatenated prefix, or a failed `bcmp` stops the loop
  at `0x3d4a4bb`. An empty prefix is admitted by the zero-length comparison.
* A prefix-matching key must have exactly `owner_prefix_length + 0x34` bytes.
  Wrong lengths **advance and continue**, via `0x3d4a340`; they do not terminate
  the scan. The prior unsigned shorter-than-base check is retained separately.
* Loads at `0x3d4a3c7..0x3d4a3f0` extract 20 raw bytes followed by four unaligned
  qwords, all relative to the **owner prefix length**, not the concatenated
  seek prefix. The four qwords are byte-swapped and stored in reverse qword
  order at `0x3d4a43b..0x3d4a45e`: big-endian wire bytes become low-limb-first
  u64 storage. `field20` is deliberately not assigned an original source type.
* A third validity check or a null value advances without appending. A present
  zero-length value still reaches decoder `0x3d48180`.
* After the decoder call, there is no decoder-result tag check before copying
  its entire 40-byte output into a 96-byte row. Row allocation uses a 96-byte
  stride. Decoder errors are retained as row payloads, rather than filtered by
  this loop. The decoder's prior accepted-language recovery is not repeated.
* After stopping, `0x46f4390` is called and the wrapper selects output tag 5 or 3.
  Iterator and options destruction follow. Those result/error ownership semantics
  and landing pads are exported, but excluded from the Rust projection.

The symbol-level inference is a storage-table prefix enumeration of keys carrying
20-byte and 32-byte fields. Concrete table identity, public method name, callers,
and whether any application invokes it are not established here.

## Candidate and offline proof

`candidate.rs::admit` implements the full byte admission/extraction primitive.
`collect` projects advance/stop and retains an opaque decoder result, including
`Err`. Input rows represent an already-positioned cursor. Null pointers and each
of the three validity observations are explicit inputs, not real pointer accesses.
The synthetic decoder in the loop test is an injected test boundary, not a
replacement for `0x3d48180`.

Run from repository root, with no arguments:

```sh
python3 research/work-items/RE-001-i11358-w13n5-storage-prefix-scan/replay.py
```

Only independently compiled Rust is executed. No captured code is executed,
loaded as a library, or emulated. All fixtures are synthetic in-memory bytes;
there is no database, public networking, chain data, signing, or filesystem scan.
The replay authenticates the target before compiling. Its temporary build files
are under this packet and removed on completion. The target defaults to the
repository artifact; an isolated packet copy can carry that same artifact as
`target.bin`. No CLI argument or machine-specific source/cache path is required.

`offline.log` records 33,800 comparisons against an independent address-ordered
Python projection of the pinned instructions: 2,328 rows, 6,576 skips, and 24,896
stops, with no disagreements. Cases cover empty prefixes, additional query lengths
0 through 53 at selected boundaries, every key length through base+55, null keys,
null values, each validity check, embedded NUL/invalid UTF-8/random bytes, every
single-byte key mutation for selected bases, and 2,000 randomized valid rows.
This is a **static-derived model comparison**, not differential node execution.

29 local instruction mutations are rejected with artifact/body hash guards
bypassed for those controls. Four compiled Rust mutants disagree on 2,328 to
6,952 cases. A fifth changes required tail length from 52 to 51 and panics on
an admitted undersized tail (exit 101 after 255 completed lines). That is a
successful negative control, not a passing candidate. `initial-negative.log`
retains the first harness run, which correctly detected that panic but had not
handled nonzero mutant exits; the final harness records both exits and differences.
The ordinary candidate's successful execution is still mandatory.

The loop test retains a synthetic decoder error, skips a wrong-length key, and
stops before a later otherwise-valid row after a prefix mismatch. Two candidate
builds are byte-identical. The complete candidate admission symbol is 555 bytes
versus the 1,097-byte native wrapper: raw unequal, no operand masks or aligned-byte
credit. These have different scope and ABI; the comparison explicitly does not
claim a full-function match. `isolated-replays.json` records identical complete
replay output in two different absolute directories, each containing only this
packet and the authenticated artifact.

## Checks and limits

`make doctor verify` passed before edits: analysis ready, exact rebuild not ready;
Ghidra and rustc 1.94.1 were unavailable; pinned rustc 1.95.0 was available.
`make reproduce` output is retained in `reproduce.log`. Focused existing iterator
checks and catalogue results are retained separately. Full unsharded `make test`
was not run, per assignment. Final verification details are in `validation.md`.

Allocation failure, overflow-sized impossible slices, concurrent iterator mutation,
seek/comparator behavior, RocksDB I/O, status error construction, native cleanup/
unwinding, the value decoder implementation, and whole-node equivalence remain
outside the candidate. The full FDE is evidence context, not claimed implementation
coverage. Next work should establish the native wrapper's final status/error
ownership and callers before integrating this primitive into an actual RocksDB
backend. This packet does not complete RE-001, #11358, or #3929.

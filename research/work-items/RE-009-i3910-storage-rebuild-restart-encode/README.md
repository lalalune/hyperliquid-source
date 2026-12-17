# RE-009 / #3910: Rust restart-block encoder and index-value composition

Component: storage. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `21fefa6fa26407239b4b8efc30299b68f4905a59`; this increment depends
on that prior index-candidate implementation. Overlap review used main
`5314014a39a990d727d798ec75f5d1102739ea9f` after a successful pre-commit fetch.
New independently authored MIT
Rust: `src/node115-db/src/block_reader/restart_encode.rs`, exported by
`block_reader::index_value::restart_encode`. No acceptance gates or generated registries change.

## Gap and overlap

The preceding index-value packets recover value bytes and candidate selection,
but leave shared-prefix calculation, restart scheduling and block framing to
callers. This increment supplies that missing Rust encoder. It does not claim
to discover already documented dependency behavior: latest main contains
`RE-001-block-builder-115`, a Python model and broad static/emulation packet,
and `RE-009-sst-restart-block-115`, the Rust ordinary-block reader and public
reference fixtures. Main had no Rust block builder. The earlier Python model
is not imported or executed here; no captured instructions are executed or
emulated. The four archived public-source output fixtures are reused unchanged.
This is embedded RocksDB behavior, not newly attributed first-party code.
The target-bound seed catalogue has no inferred reference-address seeds.

## Original observations

All addresses are original ELF VAs. `observations.json` records five indexed
FDEs, their file offsets, complete body digests and every decoded control
transfer. `selected.asm` retains compact original instructions, not whole dumps.
Static replay authenticates the full target, covers all 1,716 bytes without
disassembly gaps, checks internal direct branch destinations, and verifies ten
bounded direct call sites. This is not an exhaustive caller/vtable census.

- Constructor `0x6129a00..0x6129b0b`: interval at +0, key-sharing flag at
  +4 and value-delta flag at +5; initial restart array contains zero; counter
  +0x48 and previous-key length +0x58 are zero. Binary-search mode leaves the
  hash annex disabled (+0x80). Native C++ layout is evidence, not Rust ABI.
- Add `0x612a1b0..0x612a4f2`: signed counter >= interval at 0x612a1f1
  starts a restart, storing the low 32 bits of the pre-entry buffer length,
  and resets the counter/shared count. Otherwise the loop at
  0x612a370..0x612a3a4 compares bytes up to the shorter key length.
- Header calls at 0x612a22e/239 emit shared and suffix lengths when value
  deltas are enabled. Calls at 0x612a3d2/3dd/3e9 emit those two fields plus
  the **absolute value** length otherwise. Each argument is narrowed to u32.
  These are real calls to `0x61bd410`, not inlined varints.
- At 0x612a29a..0x612a2b2, delta selection requires BOTH a nonzero shared
  count and the value-delta flag. Zero common prefix away from a restart
  still selects an absolute value. Empty delta slices have no fallback.
  The counter increments at 0x612a32d; previous key is replaced only when
  key sharing is enabled (tail jump 0x612a49f to string replace).
- Finish `0x6129c10..0x6129d88` appends each restart as fixed little-endian
  u32, then passes flag zero and the restart count to `0x612ce90..0x612cea6`
  in binary-search mode. The helper sets bit 31 only for flag exactly one;
  thus this mode writes the unmodified count. Empty output is eight bytes,
  zero offset followed by count one.
- Varint32 `0x61bd410..0x61bd4e9` splits at 7, 14, 21 and 28 bits,
  sets continuation bits on preceding groups, and uses at most five bytes.
  The existing independent varint64 writer with u32-narrowed inputs supplies
  those bytes in Rust; no original instructions are transplanted.

Four checked incoming Add sites (0x61455d7, 0x6145623, 0x614592f,
0x614597b) connect this encoder to the preceding index-builder packet.
The recorded calls also distinguish string append/replace PLT transfers,
vector growth `0x612a020`, annex Add `0x612ca80`, length-error and stack-fail
paths. Allocation, hash annexes and exception behavior are excluded; their
presence is not counted as resolved helper closure. No compiler-byte comparison,
relocation normalization, raw equality or full-function identity is claimed.

## Implementation and replay

From repository root on Linux x86-64, offline:

```sh
make doctor > work/worker6-doctor.log 2>&1
make verify > work/worker6-verify.log 2>&1
bash research/work-items/RE-009-i3910-storage-rebuild-restart-encode/replay.sh
```

The no-argument replay writes only ignored `work/worker06/restart-encode/`
and `work/worker06/db-target/`; it does not modify tracked files. It uses
rustc 1.95.0, binutils 2.42, Capstone 5.0.7, and repository Python ELF/FDE
readers. `static.py --record` was used once to export this packet; normal replay
only compares. `MANIFEST.sha256` authenticates packet files; `source-hashes.txt`
records the exact new Rust source and value/varint dependencies used.

`RestartBlockEncoder` implements the normal allocation-success binary-search
path. Positive signed intervals are required; returning None for invalid
configuration is an authored guard. Consuming `finish` prevents repeated finish
or append-after-finish, an authored ownership restriction. Keys/order and delta
availability remain caller responsibilities. Full slices are appended after
u32 wire narrowing as observed; callers must keep block/field sizes representable.
No key comparator, separator shortening, first-key capture or hash annex is added.

Seven Rust tests run in debug and opt-level 3 with overflow checks enabled.
They include four prior public-reference fixtures, two independently hand-laid
index wire fixtures, 40 combinations of interval and flags (3,200 composed
index entries), empty/identical/shortened keys, zero-prefix non-restarts,
optional/empty first keys, empty delta values, lengths/shared counts across
127/128 and 16383/16384, invalid intervals, and i32::MAX interval.
Corruption checks alter shared counts, restart offsets, footer count and
first-key lengths, and truncate each nonempty prefix of a single entry.
Eight compiled implementation mutants exercise restart timing/offset, header
mode, absolute/delta selection, prefix state, initial restart and endian order.
All are rejected. Existing 13 library, 3 index-value and 3 restart-reader tests
also pass offline/locked with at most two build jobs. Raw output: `validation.txt`.

Doctor and verify passed before editing. The first final verify rejected an
export added to `block_reader.rs`: an older packet pins that entire file. That
edit was removed; the export is now in the unpinned index-value module, with
prior evidence unchanged. Focused replay, formatting and diff checks passed
again after the move. Final `make verify` then passed: 9,656 manifests and
70,577 entries, with one pre-existing grandfathered row. Full-suite/catalogue
validation is coordinator-owned.
No inventory or literal interpretation changes, so `make reproduce` is not
applicable. The archived public C++ fixture generator is not rebuilt here.

## Remaining gaps

The independent Rust encoder closes normal binary-search entry/restart framing
and its composition with the index-value encoder. It does not close database
lookup, the SST writer integration, hash annexes, allocator/exception identity,
C++ ABI, or a whole-module denominator. Large allocations beyond fixture sizes
and u32 field limits are not exercised. No gate credit is requested.
Next bounded question: reconstruct the delta index-entry reader and restart
navigation using its native iterator boundaries, then connect table lookup.

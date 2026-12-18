# RE-009 / #3910: Rust data-block hash annex and lookup helper

Component: storage. Sole target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `b3b10d332` (round-8 clean branch from fetched main).
Independent MIT Rust: `src/node115-db/src/block_reader/hash_index.rs`, exported
as `node115_db::data_block_hash_index`. No gates or shared registries change.

## Gap and overlap

Prior worker commits `0855cbcd5`, `21fefa6fa` and `1af867a80` recover index-value
encoding, candidate selection and binary-search restart framing. The last is now present on main as `b41075a9f` and is not modified here. Its unresolved
annex direct call is `0x612a31b -> 0x612ca80`; the associated Finish caller reaches
`0x612cc80` (the highest-address outstanding substantive annex builder callee).
The higher varint helper is already implemented by the earlier work; standard
allocator/string PLTs are not a new storage implementation target.

`RE-001-block-builder-115` already documents annex semantics in Python/static
research, and `RE-001-hash-entry-61c34a0-115` documents its hash. This increment
claims **new Rust implementation**, not discovery of those established rules.
There was no annex implementation in the registered storage paths and no byte
window at the selected annex/Hash addresses. The digest-bound seed catalogue is
empty. Existing catalogue scope includes block readers and RocksDB wrappers.
The native Init and Lookup caller paths are freshly checked below. This is
RocksDB dependency behavior, not newly attributed first-party code.

## Observations and original evidence

`observations.json` records 11 complete indexed FDEs (4,893 bytes), actual FDE
file offsets, body SHA-256 values and all decoded control transfers. Addresses
are original ELF VAs. `selected.asm` preserves compact original instruction
bytes with no trailing whitespace. Static replay checks full extent decoding,
internal CFG destinations, six direct call edges and two constructor constants.
No captured instructions are executed or emulated.

- Add `0x612ca80..0x612cc47`: unsigned restart >253 clears enable and returns
  without hashing/recording/accumulating. Otherwise it calls `0x61c34a0` with
  seed `0x18d`, records hash:u32 and restart:u8 in an eight-byte native record,
  then adds the per-key f64 increment to the accumulator. It does not read the
  enable flag itself. Vec allocation is an authored Rust replacement.
- Finish `0x612cc80..0x612ce0c`: `cvttsd2si eax` converts the accumulator;
  narrowing to u16 and setting bit zero produces the bucket count. NaN or
  out-of-i32-range conversion gives `0x80000000`, hence one bucket. Initialize
  buckets to 255; `hash % count` selects a bucket. Equal restart values retain
  their hint; unequal values become 254, which stays a collision. Append the
  buckets and little-endian u16 count. Compiler byte identity is not claimed.
- Reset `0x612ce10..0x612ce2f`: zero accumulator, set enable, clear vector length.
  The enclosing builder's conditional Reset gives sticky disable; the direct
  annex helper itself re-enables. Rust exposes this distinction explicitly.
- Init `0x612ce30..0x612ce48`: load the final u16 count, subtract count and two
  from the supplied u16 size, return the map offset. Rust rejects zero count,
  undersized or >65535-byte inputs rather than reproducing unchecked access.
- Lookup `0x612ce50..0x612ce89`: hash with seed `0x18d`, unsigned divide by the
  u16 count, load an unsigned byte at map offset plus remainder. Rust returns
  a typed hint for 0..253, collision=254, empty bucket=255.
- Hash `0x61c34a0..0x61c3525`: wrapping 32-bit word mixing with `0xc6a4a793`,
  little-endian four-byte words, **signed** remaining bytes, and no final tail
  mix for lengths divisible by four. This is non-cryptographic lookup hashing.
- Constructor `0x6129a00..0x6129b0b`: enabled mode chooses reciprocal ratio;
  nonpositive ratios use 4/3. NaN takes division. Repeated f64 addition matters:
  six additions of 4/3 remain below eight, selecting seven buckets, not nine.
  The two RIP-relative f64 values are checked from original bytes.

The full native builder Finish and Add FDEs bind the first two edges above.
A fresh .text direct-call candidate scan, confirmed by decoding containing
FDEs, found Init at `0x60f4c77` in `0x60f4a00..0x60f4cb5`, and Lookup at
`0x60fc4d9` in `0x60fc480..0x60fcadb`. The Init caller removes the four-byte
outer trailer before passing size; the Lookup caller removes the eight-byte
internal-key suffix. After Lookup it tests 254 separately; **255 selects the
last restart**, not an immediate not-found result. Thus this module reports
bucket hints only. Caller comparator/fallback and full database Get are open.
The replay binds those two actual sites; it does not claim an indirect-call census.

## Replay and validation

From repo root, with pinned Rust 1.95, Python/Capstone/pyelftools and g++:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-hash-annex/replay.py
```

Replay writes only ignored `work/round8-6/hash-annex/`. It resolves the checkout
from its own path, takes no arguments, needs no network and rewrites no tracked
files. Only freshly compiled source test/reference programs execute. The C++
reference harness links unchanged vendored RocksDB `data_block_hash_index.cc`
and `hash.cc` under their retained Apache-2.0/GPLv2 and applicable BSD notices.
No public-source implementation was copied into the independent Rust file.
The reference is supplemental to the #115 instruction evidence, not a claim
that the whole vendored revision equals the target. Native special float cases
are tested separately because portable C++ float casts are not a target oracle.

84 reference cases cover seven utilization ratios, 0..143 entries, high-bit
keys across all four tail lengths, repeated/absent keys, collisions, serialized
prefix preservation and both hashing and lookup results. The output digest is
pinned in `reference.sha256`, avoiding a large fixture dump. Four Rust tests
pass in debug and opt-level 3 with overflow checks; explicit cases cover empty
annexes, restart 253/254/255/256/u64::MAX, disable/reset, repeated f64 addition,
65535/65536 count narrowing, NaN/infinity/overflow conversion, every bucket
byte, malformed counts/lengths and even-count reader acceptance. Nine compiled
mutants (limit, signed tail, accumulation, collision, equal hint, seed, endian,
float overflow, reset) must fail assertions. Existing library/index-value/
restart-reader tests pass (19+3+3). Cargo jobs are limited to two.

`validation.txt` retains actual replay output. `source-hashes.txt` records Rust
and reference dependencies. Initial `make doctor verify`, `make reproduce`
(required for the constructor constant interpretation), and final `make verify`
are recorded in `verification.txt`; verbose logs stay in ignored work. Full
suite and catalogue are coordinator-owned. No failure is bypassed.

## Limits and next step

This implements normal allocation-success annex behavior with safe Rust API
and framing guards. No C++ object ABI, allocator/exception/unwind identity,
PLT implementation, relocation normalization, raw compiler equality, full SST
writer integration or whole-ELF identity is claimed. Direct transfers are
recorded, not counted as resolved relocation closure. Finish's exception edge
to `0x612cc48` is outside its hot FDE and remains unimplemented. No gate credit
is requested. Next: bind the `0x60fc480` iterator's collision fallback and
restart seeking to the existing data-entry reader before integrating table Get.

## Resumed verification

Resumed on the existing branch without merging or rebasing. Refreshed main
inspected: `b2ebe0cd1d76501f989f9c9251794657670d54b6`.
No overlapping Rust annex implementation was present; the library export file
matched the base. The complete original replay, `make doctor verify`,
`make reproduce`, and an independent final `make verify` passed again.
A redundant concurrent fetch failed with `Unable to create .git/shallow.lock:
File exists`; no lock was removed. The earlier fetch advanced the inspected tip.
Full suite/catalogue remain coordinator-owned.

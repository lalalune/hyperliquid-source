# RE-001 / #11358 / #3929: SST sequence/time pair restoration

Component: storage. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet adds an independent MIT Rust implementation of the complete byte
and state semantics of `rocksdb::SeqnoToTimeMapping::SeqnoTimePair::Decode`.
It restores the two varint fields from SST sequence/time metadata while preserving
partial mutation on malformed input. There was no Rust implementation found by
the focused searches in `duplicate-search.json`. This address already has an
upstream C++ dependency comparison: it is **not a newly discovered function or
new byte-coverage claim**. The new result is the Rust candidate, fresh compiler
comparison, and target-grounded invalid-input differential.

`base.json` records HEAD and the available coordinator/w15 snapshot. The old
untracked w12n5 blob-header packet was preserved, excluded from this change, and
not rerun. The dirty checkout was not switched, fetched, reset or merged. Only
this new directory was edited. No existing pinned source was modified.

## Reproduce

From a repository root with the authenticated artifact materialized:

```sh
python3 research/work-items/RE-001-i11358-w15n5-seqno-time-pair/replay.py
```

No arguments, Cargo, registry access, historical Git objects, network or target
execution are required. Python 3.12.3 with pyelftools and Capstone, rustc 1.95.0
`59807616e`, GNU g++ 13.3.0 and binutils 2.42 were used on Linux x86-64.
The exact compiler commands and flags are in `replay.py`; all build outputs go
in ignored `.scratch/` within this packet. Rust uses edition 2021, optimization
level 3 and panic=abort. C++ uses C++17, O3, NDEBUG, POSIX/Linux defines,
function/data sections, full control-flow protection, strong stack protection,
and linker section garbage collection. These are the measured candidate flags,
not a claim about all original node build flags. The Rust candidate needs only
std, so it is compiled directly without a synthetic Cargo graph or lockfile.

The C++ reference method is an exact excerpt of lines 203–211 of official local
RocksDB 8.1.1 `db/seqno_to_time_mapping.cc`, from
`librocksdb-sys 0.11.0+8.1.1`. `source-inputs.json` pins the exact 17-file compiler
header/source closure, obtained with g++ `-MM`, plus the original method file.
Copies in `upstream/` make replay independent of a mutable shared crate or
machine-specific registry. They retain upstream notices and Apache-2.0/BSD
licenses; they are not relicensed MIT. `reference-decode.cc` retains the original
notice; `reference-driver.cc`, `candidate.rs` and `replay.py` are independent MIT.
The local archive identity previously recorded for this public crate is
`d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`;
this replay validates individual source bytes, not availability of that archive.

## Binary observations

All addresses are ELF virtual addresses, not guessed Ghidra addresses.
`target.json` binds complete body hashes, file offsets, raw FDE records, and
literal bytes to the full target digest. Corresponding `.hex` and `.asm` files
preserve complete selected bodies and disassembly (objdump trailing whitespace
trimmed for git diff checks; instruction bytes are unchanged). The original bounds were
checked against pyelftools `EH_CFI_entries()` FDE initial_location/address_range;
replay verifies the full artifact, exact body bytes and original FDE bytes.
`catalogue-subset.json` preserves only the precise vendor-census records used,
not a whole shared catalogue or byte-window registry.

- Pair decoder: `[0x5f38be0, 0x5f38d08)`. Two calls to `0x61bd540`, at
  `0x5f38c17` and `0x5f38c3c`, write to pair offsets 0 and 8 respectively.
  The first success stores the new Slice pointer and length at `0x5f38c28`
  and `0x5f38c38`, before attempting the second field.
- Varint helper: `[0x61bd540, 0x61bd58b)`. It advances a local pointer only;
  stores the output value only on a terminating byte; accepts shifts through
  63; returns null for exhaustion or continued input beyond ten bytes.
  The final shift is 64-bit and discards excess high payload bits. Nonminimal
  encodings are accepted. Strict canonical-varint validation would differ.
- Failure of the first field leaves both fields and input unchanged. Failure
  of the second leaves its old time value, but retains the newly decoded
  sequence and its consumed prefix. Error text is `Invalid sequence number`
  at `0x441a7c` or `Invalid time` at `0x44b332`; the common status constructor
  call at `0x5f38cce` passes code 2. The stack-canary failure call is separate.
- The complete `SeqnoToTimeMapping::Add(string)` body is
  `[0x5f3a2e0, 0x5f3a5db)` and calls the decoder at `0x5f3a3d8`.
  Licensed source identifies the consumer as delta-encoded sequence/time
  mapping restoration. This identifies a storage metadata primitive; it does
  not establish that a particular node configuration enables this metadata.

The names/ownership come from the prior licensed-object census, then are
rechecked by compiling the method and helper. Instruction stores/branches,
complete extents, caller edge and literals are direct binary observations.
Interpreting the two fields as sequence/time and their consumer as SST metadata
is source-supported attribution. First-party node wrapper ownership is not
claimed. No comment seed or section membership was used as a function boundary.

## Comparison and controls

`replay.log` preserves fresh comparison results, raw candidate body hex,
relocation records, compiler identities and golden output tuples. Each tuple is
(status 0=OK/1=sequence-error/2=time-error, consumed bytes, sequence, time).
The C++ reference is executed only after compiling licensed source; the target
artifact is only read as data.

The Rust and C++ outputs agree for 71,667 deterministic offline inputs: all
65,536 two-byte strings, explicit empty/zero/max/nonminimal cases, multibyte
boundary cross-products and every truncation of those encodings, suffixes,
every possible tenth byte in either field, and 4,096 seeded arbitrary strings.
Eleven golden expected states are independently tied to the target branches,
including retained sentinels on failure, partial update after a valid sequence,
ignored trailing bytes, and tenth-byte truncation. The input generator and
output digest make the fixtures independently replayable without a large file.

Compiled mutations are required to disagree: strict tenth-byte rejection
(258 differences), delayed first-field commit (33,779), and swapped fields
(54,116). A modified artifact byte must fail full-digest validation. A modified
nonrelocation instruction byte must fail the normalized comparator. Controls
use explicit checks, not assertions that optimization could disable.

Fresh C++ `Decode` is 296 bytes, matching the complete target extent. Its raw
hash is `2e8445af313e9f30a9e5c9cc585560e86fb8ce9b32bc662cc60e10fd0e0c3d2a`.
It matches after masking exactly eight four-byte relocations at body offsets
56, 93, 188, 200, 239, 260, 272 and 292, established from fresh ELF relocation
records and checked against the focused prior record. The mask covers two
varint calls, four literal references, the status constructor and canary
handler. Direct call destinations and the two nonempty literals are separately
checked; matching this mask does not prove the status allocator/exception path.
The fresh complete 75-byte C++ varint helper matches raw target bytes.

Fresh Rust `decode_pair` is 251 bytes versus the target's 296 bytes: **unequal
extents and no machine-code/ABI identity claim**. Its complete bytes and hash
are retained; no truncation, padding, transplanted bytes or normalization was
used for Rust. The Rust Result/slice API deliberately differs from the C++
Status return buffer. Status allocation, message formatting, C++ object ABI,
exception/unwind behavior, Rust panic relocation/data closure, whole-ELF
relocations and the node caller integration remain outside this recovery.
The safe Rust input contract is a valid borrowed byte slice and distinct pair;
invalid C++ pointers or aliasing outside that contract are not modeled.

## Validation and limits

`make doctor` reports analysis-ready, exact-rebuild-not-ready. `make verify`
passed before work; the final result is in `verify.log`. `make reproduce`
passed and reproduced both retained inventories. The focused command
`python3 -m pytest -q tests/test_fde_extents.py` passed all 20 tests.
`make catalogue-check` failed with the existing stale
`research/catalogue/byte-coverage.json`; no tracked shared inputs were changed,
and no generated files were regenerated. The unsharded full test suite was
intentionally not run under the coordinator's sharding instruction.

The first replay exposed an overly broad text replacement in a negative-control
source generator, causing a mutant compile error. That original failure is
retained in `initial-negative-control-build.log`; the generator was restricted
to one replacement. The final replay requires all three mutants to compile and
then fail the semantic comparison. No original negative result was discarded.

`isolation.json` records two fresh absolute repository roots below `.scratch/`,
each containing only this packet and a copy of the required target artifact.
Both rerun all controls and rebuild both candidates. Python compares complete
replay output and each focused source file hash across the roots, independently
of crate hashes. `isolation.log` preserves their output and path checks.
No captured executable, service, keys, signing or networking were used.

No progress gate, numerical coverage credit, full checkpoint compatibility,
RocksDB backend integration or complete node equivalence is requested. Next:
recover and test the enclosing delta accumulation and insertion/error policy,
then connect an accepted primitive to a validated restoration consumer.

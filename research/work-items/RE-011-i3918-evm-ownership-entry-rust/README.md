# RE-011 #3918: complete Rust storage-entry helper comparison

- Component: evm, storage value ownership; worker 33; independently authored MIT.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `120f0989056f10690d71bf72f5fde8537d040ba5`, fetched successfully before
  switching the clean checkout to `codex/verified-round8-33`.
- Status: complete source-built helper and static structural correspondence;
  unequal compiled extent, **not raw or normalized machine-code identity**.
  No captured executable or instruction control flow is run or emulated.

## Distinct question and scope

The lowest-address executable caller in the earlier worker-33 ownership packets
is `0x3ed6d80`. The existing `RE-011-state-map-probes-115` and
`RE-011-storage-cache-load-115` packets describe it with Python, explicitly
leaving Rust unimplemented. Searches of all branch history, current source,
READMEs and registered byte windows found no Rust comparison for this body.
On resume, checked available `origin/main` tip
`2bc7d09cfe76b398b49169a87281b965dc57c2e6`: references to this address remain
in the Python probe/storage-load packets and prior ownership evidence, with
no Rust implementation or registered byte window for this helper. Two final
fetch attempts failed because `.git/shallow.lock` already existed; it was left
untouched. This is a freshness limitation, not a claim to have fetched latest main.
Earlier worker-33 commits `3613bd136`, `17bf8f3df`, `f008455cf`, `60ee48d7a`
address movement, rehash compatibility, compaction and allocation results;
none implements this entry helper. The allocation packet is not a replay dependency.

This packet implements the complete entry helper at the direct storage-loader
call edge, including all key comparisons, probe groups, result words, reserve
arguments, and return paths. It does not repeat reserve/compaction proofs.
The EVM catalogue identifies storage-state adapters; the #115 seed catalogue
has no candidate addresses. No inventory/literal analysis or gate is changed.

## Original evidence and new comparison

`static_compare.py` authenticates the whole ELF and obtains the actual FDE
`0x3ed6d80..0x3ed6edc` (348 bytes, 96 instructions). It checks the direct
loader edge `0x433bd38 -> 0x3ed6d80`. Addresses are original ELF VAs, mapped
through sections. The source symbol is the entire 345-byte, 95-instruction
`.text.storage_entry` from a fresh object. `disassembly.txt` retains both complete
small bodies with instruction bytes and no trailing spaces. `results.json`
records hashes, FDE, all direct branch destinations, region extents, the
canonical instruction lists and original compiler relocations.

The comparison partitions **every instruction in both bodies** into 14 regions:
prologue, hash, SIMD setup, initial position, group load, candidate comparison,
next candidate, EMPTY test, next group, occupied output, miss growth test,
vacant output, return and reserve boundary. It checks all regions, not a
selected matching prefix. The differences are explicit:

- Hash: read-only `mov/xor/mul` slices yield identical symbolic expressions
  in every live output register. Only commutative operand ordering is
  canonicalized; both 128-bit product halves remain in the expression.
- SIMD setup: exact instruction patterns differ in the temporary register and
  scheduling of independent control/mask loads. Both leave the same live
  registers: `xmm0` broadcasts h2, `xmm1` is all ones, RAX=ctrl, RCX=mask,
  RDI=0, RDX=hash. The overwritten arithmetic flags are not live at the loop.
- The target uses NEG then IMUL by 104; the source uses IMUL by -104. Their
  offsets agree modulo 2^64; the following key comparison overwrites flags
  before any branch consumes them. Valid-buffer pointer bounds are assumed.
- Neutral two-byte padding moves between regions. Independent vacant key-half
  stores exchange order. The common return block changes physical position:
  a jump becomes fallthrough and vice versa; both edges are checked explicitly.
- GOT relocations are matched by identity: source GLOBAL_SEED corresponds to
  target slot `0x64dfa78 -> 0x64ffe90` (NOBITS, value unspecified); source
  storage_reserve corresponds to slot `0x64e7028 -> 0x3ee1680`.

Other region instruction strings and branch destinations compare exactly.
There is no target-byte transplantation, assembly source, source-size truncation
or aligned-byte percentage. These local equivalence arguments require review;
this is not an automated general-purpose machine-code equivalence theorem.

## Ownership and boundary contract

`entry.rs` uses the observed header layout: ctrl +0, mask +8, growth +16,
items +24, seed +32. The row stride is 104; only its first 32 key bytes are
read. The entire 72-byte value/metadata remainder is untouched.

Each 16-control group checks every h2 candidate and all 32 key bytes **before**
EMPTY can end lookup. Candidate iteration clears its lowest bit. Subsequent
probe positions use increments 16,32,48,... modulo the bucket mask. DELETED
128 is distinct from EMPTY 255. Small-table mirror padding remains valid
because lookup always checks candidates before the padding EMPTYs.

On hit, only output words 0..2 are written: `[0, bucket_end, table]`.
The trailing 24 bytes are preserved, not zeroed. No growth call occurs on hit,
even if growth is zero. On miss, zero growth calls reserve with
`(table,1,&table.seed,1)` before producing `[table,hash,key[32]]`.
The cached hash/key and table reference survive that call; the result contains
no old bucket/control pointer. The helper does not inspect the reserve return
value or re-probe. Its infallible-mode handler behavior is a callee assumption.
The source cold-call annotation is a code-generation choice, not a recovered
original source attribute.

## Replay, independent tests and controls

From any repository root containing the pinned artifact and existing tools:

```sh
python3 research/work-items/RE-011-i3918-evm-ownership-entry-rust/replay.py
sha256sum -c research/work-items/RE-011-i3918-evm-ownership-entry-rust/MANIFEST.sha256
```

Requires Python 3, Capstone 5.0.7, pyelftools and rustc 1.95.0. No Cargo graph,
new dependencies or network. Default replay writes only removed temporary
paths under ignored work/, never tracked files. `--record` explicitly regenerates
the retained comparison outputs. Compilation is sequential, at most one rustc
at a time, with `--edition=2024 -O -C codegen-units=1`; object build adds
`--crate-type=lib --emit=obj`. Each temporary source directory is remapped to
`entry-packet` so diagnostic paths do not impair reproducibility. Two source
builds in different directories produce identical objects and executables.

The Rust driver calls only authored code, against real allocated aligned
buffers. A separately written Python oracle scans logical circular groups;
it uses neither SIMD bit masks nor physical reverse-row pointers. **22,816**
cases compare exact hit/miss results and reserve counts. They include every
individual key-byte difference, each candidate lane, bucket counts 4..256,
zero/nonzero growth, h2 0/127, mask-zero empty singleton, empty allocated
tables, tombstones, wraparound, colliding
controls, and up to 16 consecutive probe groups. Fixture/output hashes are
retained. Some collision fixtures deliberately use arbitrary controls and
repeated nonmatching keys: they test this helper's memory-safe local contract,
not correctness of insertion-generated tables.

The driver additionally checks unchanged entire payload/control allocations,
16-byte buffer guards, output guards, untouched occupied tail, returned output
pointer, table identity, seed/item preservation, and exact reserve arguments.
The reserve fixture publishes a different allocated control pointer/mask/growth;
it is an explicit boundary model, not an implementation of the real callee.

Eight separately compiled semantic mutations are rejected: h2 shift, row stride,
EMPTY/DELETED confusion, reserve on a hit, omitted reserve, ignored fourth key
word, clobbered occupied tail, and probe stride. The complete structural
comparison rejects each too. Six additional **same-extent** object corruptions
(seed offset, h2, branch polarity, row stride, probe increment, reserve amount)
are rejected by structural checks after target authentication, rather than by
a whole-file hash or source-size mismatch. Corrupted authored code is never
presented as reconstruction. Only the authored semantic variants execute;
object-byte corruption controls are static only.

## Validation and remaining gaps

`make -j2 doctor verify` passed; full logs are in
`work/worker33-round8/doctor-verify.log`. Resumed validation also passed `make -j2 doctor verify` (full log in
`work/worker33/doctor-verify-final.log`) and the no-argument replay with all
22,816 cases. Default replay and manifest verification are recorded in `checks.log`. Full-suite/catalogue integration belongs to the
coordinator. No literals/inventory interpretation changed; `make reproduce`
is not applicable. Original exploratory failures are retained in
`initial-checks.txt`; none is counted as validation.

Assume nonaliasing aligned output/key/header, valid allocated rows and mirrored
controls, a power-of-two bucket count with an EMPTY control, stable seeds, normal
ABI behavior, and the reserve boundary contract. The helper's memory footprint
and output layout are covered; global seed initialization, the reserve body,
allocator/panic behavior, full caller/data object closure, unwind integration,
whole-component identity and whole-ELF matching remain open. No gate requested.
Next compare the complete source-built storage reserve/growth body while
preserving this caller's infallible boundary and vacant-entry ownership.

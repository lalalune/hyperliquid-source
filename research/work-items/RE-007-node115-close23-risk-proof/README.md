# RE-007 #3916 · #115 outcome and question description replacement

Base tested: 8833ec0d4ced1464d27f3c704c078e0b3067a8c1 on Linux x86-64.
Static input artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Only this packet changes. Candidates for coordinator review under risk,
both **unmatched**. No registration, gate, shared source or prior result changes.

| Update | Full FDE range | Unplaced equal | Outside ELF fields | After independent placement |
|---|---|---:|---:|---:|
| outcome | 0x3c08910..0x3c08a5f | 291/335 | 288/299 | 324/335 |
| question | 0x3c08d00..0x3c08e45 | 280/325 | 278/289 | 314/325 |

## Ownership and evidence

The mapped inventory only bracketed these two ranges. RE-010-node115-outcome-handlers
already identifies operations 4 and 6 and the description semantics. This adds
compiled bodies and independently placed fields. The three dispatch FDEs
0x2c59960, 0x55cfe90 and 0x55d1ff0 call through GOT slots 0x64e7d68 and
0x64e7d90 at offsets +0x191 and +0x5ce. RELATIVE addends give the entries.
Focused E8/E9 and FF15/FF25 scan with the question-outcome packet's callers.py
found zero direct and three indirect sites per update. Replay checks those six
sites, the FDE PC, extent, CIE reference and LSDA pointers directly in the ELF.

Both use the same two book maps as risk's registered question compatibility
check. The outcome map at +0x90 has 160-byte buckets keyed at +0x98, the
question map at +0xd8 has 120-byte buckets keyed at +0x70. Empty, singleton
and hashed paths converge on a miss (0x155) or a length check. A miss wins
over excessive length. Above 3000 bytes, the input is released if allocated
and its length returned at output +24 with tag 0x158. Success drops the old
allocation, moves the three words to row +0x58 or +0x18 and returns 0x1a2.
The exchange callers stay separate. Shared book layout, lookup specializations
and a risk-side mutation support the proposed ownership. Final partition is
for review, especially given other outcome transfers to exchange.

## Predictions and limits

* The disjoint check at 0x3c0a5b0 supplies the hash and both specialized
  get_index_of calls in question then outcome order. The addition at
  0x3c093d0 corroborates the question pair and supplies the mutable indexing
  Location and bounds panic slot. Target and object Location records share
  line 820 column 30. The target path ends in indexmap/src/map.rs. Build paths
  and lengths differ. The clone at 0x3d37ae0 supplies the repeated sdallocx
  slot and unwind PLT call. Replay binds PLT32, GOTPCREL and PC32 by object
  symbol, kind and addend, then compares S + A - P as signed integers.
  All 18 fields (72 bytes) agree without editing code. No masks outside
  those fields. The two 244-byte helper objects differ at 32 bytes from
  their respective targets and 54 from the other specialization. This is
  corroboration only. Foundation already carries the three lookup/hash
  targets. No new helper, allocator, panic or PLT identity credit.
* The 22 residual bytes are two differing bytes per unsigned length test
  (jbe 3000 versus target jb 3001) and nine per pair of reversed stores
  (tag then length versus target length then tag). Replay checks both
  instruction forms, destinations, jump boundaries and the exact differing
  offsets. Same final error under ordinary exclusive output access. No
  equivalence claim for intermediate state. Each object FDE points to its
  text and exception table via PC32. Both 16-byte LSDAs match including
  padding. FDE instruction streams agree after stripping trailing zero
  DW_CFA_nop bytes. CIE/personality placement and whole unwind identity
  remain open.
* descriptions.rs is an independent layout model. String, IndexMap and the
  error enum are inferred. Opaque fields, unused variants and MaybeUninit
  reserve layout only. Insert and prehashed readers provide shared compiler
  instantiations. The binary main retains functions for inspection. Initial
  plain rustc library builds inlined hashing and used Rust deallocation.
  A shared replacement helper with ThinLTO still gave 358 question bytes.
  Direct get_mut and by-value validation gave both extents. Cargo.toml and
  Cargo.lock adapt the existing node115-risk-question-add offline build
  with the same pinned vendored dependencies, without claiming a node graph.

## Scope check

At the tested base research/progress.json and docs/PROGRESS.md show risk 3/4,
identity false. Joining the 812 mapped TSV starts to byte-coverage.json
windows plus extent_mismatches by start gives 634 risk, 106 other component,
72 absent. Conversely 396 aligned risk starts and two extent mismatches
fall outside that historical map. Neither proposed range overlaps a current
comparison. The risk catalogue has 1012 aligned comparisons (358 raw equal,
1006 relocation qualified) and 20 extent mismatches. These counts describe
records, not a denominator. The map mixes bracketed leads and cross-component
inliners. Ownership, outbound dependency and data closure, residual instructions
and module-wide raw placement remain unresolved. The earlier whole-risk proof
covers 0x3c049a0 separately.

## Offline replay from repository root

```sh
p=research/work-items/RE-007-node115-close23-risk-proof
mkdir -p work
python3 "$p/replay.py" > work/close23-replay.log
diff -u "$p/offline.log" work/close23-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use a dedicated work/c23final Cargo target directory (initially empty).
replay.py runs cargo +1.95.0 rustc and test offline, locked, release, -j2,
with -Csave-temps for rustc. ThinLTO, 16 CGUs, checked overflow. Only the
new Rust test executes. It checks empty, singleton and multi-entry lookup,
miss precedence, UTF-8 byte lengths 3000/3001, preservation on rejection,
map isolation and empty replacement. Four in-memory corruptions flip one bit
in a lookup displacement or the entry instruction of each body. All must fail.
offline.log records the object and target hex, ELF fields, residuals and checks.
LLVM private symbol suffixes can depend on build paths.

make doctor passed. make verify failed independently at packet digest
src/node115-frame-stream/src/lib.rs on the tested base. Earlier checkout
f9da05f51bbdb6ffc24375b003743eac78660f8a failed at
src/node115-agent-erase-state/nonce.rs. Neither file is touched here.

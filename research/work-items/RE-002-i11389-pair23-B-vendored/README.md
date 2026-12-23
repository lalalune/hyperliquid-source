# RE-002 #11389 — Which vendored comparisons still fail?

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependency comparisons, with transport and EVM ownership leads. Reference
`979e2fa219541d989738686f494d3d5c00d0d557`. Static offline analysis and compilation only.
No first-party or gate credit requested.

## Results

The issue listed 62 partial comparisons. The reference coverage file lists 80,
including 18 IndexMap clones. [selection.tsv](selection.tsv) fixes these 80 aligned
vendored-crates failures from the published coverage file at the reference,
SHA-256 `6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db`.
The selection is fixed so that subsequent catalogue regeneration cannot discard the failed
comparisons. The replay checks the individual registry entries and archived probes.

| Candidate set | Complete FDEs | Compared bytes | Raw equal bytes | Differences outside masks |
| --- | ---: | ---: | ---: | ---: |
| Still partial at the reference | 63 | 48,484 | 42,489 | 1,287 |
| Already replaced by qualified builds | 17 | 7,497 | 6,733 | 0 |

No selected FDE is raw-equal. [comparisons.json](comparisons.json) preserves the
source paths, offsets, hashes, original compiler relocation record pointers, every
raw and non-relocation differing byte offset and both disassemblies of the affected
instructions. Offsets and branch destinations there are relative to each entry.
The 17 additional comparisons under `prior` reproduce the previous three differences
at +275, +279 and +280. Existing [SeqMap](../RE-005-i3912-seqmap-clones/README.md)
and [SeqMap 2](../RE-005-i3912-seqmap-clones-2/README.md) replacements settle these
17 by full extent. Count each target once. The remaining 63 have individual
rejection reasons, ordered by the historical difference count. Twelve rows differ
solely inside movabs instructions with paired extension constants. A TypeId mismatch
is plausible there. Masking those constants would conceal the disagreement.

The table excludes unequal-size source candidates, other dependency categories,
uncompared FDEs and later registry changes. The open universe of functions with a
vendored source, string or caller still needs a complete ownership census.

## Which variants do the large leads require?

[xrefs.json](xrefs.json) records 109 complete FDEs, all 1,033 recovered direct call
or jump sites into them, nine RIP-indirect sites resolved via RELATIVE slots, and
700 source references. Addresses are original ELF virtual addresses. File offsets
come from section headers. An incoming E8, E9, FF15 or FF25 candidate must decode
as that instruction in a linear sweep from a containing FDE start. The incoming scan
covers .text and omits register dispatch, sites outside indexed FDEs and candidates
unreachable by linear decoding. It does not prove CFG reachability. The outgoing
list records calls and jumps other than known intra-FDE jumps. Unresolved targets
remain null. Rust source records require a file-backed 24-byte object with a
RELATIVE path pointer, plausible path length, line and column. The common
build-directory prefix is omitted. Locations can be inlined.

- **revm.** The 22,684-byte `0x433e7a0` has no observed direct caller. Four sites
  `0x29a7bb2`, `0x43444b4`, `0x5602f4a` and `0x5606fa2` call through
  `0x64e6e38`. Its revm-inspector handler.rs lines 206 and 212 correspond to
  the Call and Create cases in 41.0.0 frame_end. Callee `0x4326360` at
  `0x4340908` and `0x4341494` carries those sites plus handler.rs:190 and
  traits.rs:121. The 22,298-byte `0x4345480` has eight direct calls from seven
  FDEs. It instead has revm-context tx.rs:93 and calls `0x4320530` at
  `0x4347b13` and `0x43484bb`. Neither this caller nor this callee contains
  the inspector sites. The evidence distinguishes an inspection path from a
  plausible plain execution path. It does not identify the concrete DB or host.
  Both callers fit all ten revm-handler coordinates for 20.0.3 and 41.0.0.
  These locations alone cannot establish a unique release.
- **h2.** The 21,549-byte `0x151d0f0`, called at `0x1604d5e`, has 34 unique
  h2 coordinates. Only 0.3.26 of the four tested releases fits all 34. The
  framed read, write, settings and connection locations distinguish an expanded
  connection poll path. At `0x1520745` it reaches `0x14ee5b0`, which calls
  the known prioritizer `0x1523050`. The 15,975-byte `0x16ea7c0` instead
  reaches `0x17115a0` and thence `0x1762510`. These are separate instances.
- **Hyper server.** The 17,196-byte `0x2a66330` is called at `0x2a64c66`
  inside the FDE referencing Hyper server/server.rs:794. Its own Hyper
  server/conn.rs:1066 and :1078 sit inside UpgradeableConnection::poll in
  Hyper 0.14.29. The FDE also includes upgrade_h2, h2 server handshake and
  read-preface sites. The 13 Hyper locations fit both 0.14.29 and 0.14.32.
  The 17 h2 locations fit both 0.3.26 and 0.3.27. Calls at `0x2a67e38`
  and `0x2a68254` reach `0x2a7c890`, whose 21 positions fit 0.3.26
  versus 12 for 0.3.27. This supports an upgrade-capable Hyper server harness
  with HTTP/1 and HTTP/2 enabled and h2 0.3.26 if those instances share a release.
- **alloy-trie.** `0x430d990` spans 25,942 bytes, called by `0x430d830` and
  `0x4313ef0`. Relative to the 21,668-byte update at `0x141ff10`, it adds
  leaf.rs:139 and proof/retainer.rs:220 and :284. It makes five calls to
  `0x4315280` and three to [maybe_track_nontarget](../RE-002-i11389-alloy-trie-retainer/README.md)
  at `0x43155c0`. The three 21,668-byte copies at `0x141ff10`, `0x1441bc0`
  and `0x5bc6d00` lack these locations. Both 0.9.4 and 0.9.5 fit 40/40
  distinct alloy-trie positions in the longer body. This is a proof-retaining
  update candidate with different work and extent.

[versions.json](versions.json) gives the exact source hashes, package licenses,
release sets and rejected positions for each check. It uses the existing token
test from [the data objects packet](../RE-002-node115-data-objects/versions.py).
A token starting at every coordinate is necessary evidence under this test.
It leaves source edits, patches, features and code generation unresolved.
These large leads have no new qualified body here.

## A new source test for the remaining IndexMap clone

The only remaining growth-tag comparison is `0x4ed3490..0x4ed3649`. The
112-byte-bucket clone at `0x4ed3650` calls `0x5b53c40`. That helper calls the
72-byte-bucket clone at `0x5b53de1` and `0x5b53ed8`. The inner clone calls
`0x5b54a80` at `0x4ed3541`. [helpers.tsv](helpers.tsv) shows both copy
loops advancing 0x48 bytes, with a dword at +0x30, a gap at +0x34 and a final
16 bytes at +0x38. Its only call is the reserve path at `0x5b54b92`.
The cleanup `0x4e4f3e0` scales by nine times eight without an element-drop
loop. The [probe](probe/main.rs) tests a scalar record following the layout
hypothesis in the SeqMap packet, and a String tuple of equal bucket size.
It does not assign first-party types.

[probe.json](probe.json) retains complete independently compiled bodies as hex,
per-symbol hashes and all compiler relocation fields. Indexmap 2.7.1 and
hashbrown 0.15.2 are unmodified MIT or Apache-2.0 releases. The comparison
uses only recorded four-byte compiler displacements, with targets kept as
`target_references`. Calls through the GOT show the slot address there.

| Compiler result | Target | Raw equal | Outcome |
| --- | --- | ---: | --- |
| RawTable clone, five units | 0x4ecf350 | 380/436 | Equal outside 15 relocation fields |
| RawVecInner finish_grow, three and five units | 0x5963650 | 221/233 | Equal outside four relocation fields |
| String tuple, three units | 0x4ed3490 | 395/441 | Different at +275, +279, +280 |
| Scalar record, three units | 0x4ed3490 | Unaligned | 637 bytes versus 441 |

Both growth calls target the same 233-byte helper. The String tuple still checks
a dword against 1 and branches on inequality where the target checks a byte
against zero and branches on equality. The candidate also has allocating element
cleanup inconsistent with the target. This independently reproduces the earlier
[negative result](../RE-001-i3929-indexmap-grow-tags/README.md) without editing
indexmap. Reproduced helper matches add no registry credit. The probe does not
close helper recursion, constants, all GOT bindings, unwind data or ELF identity.
Next isolate a codegen partition that keeps the scalar slice clone out of line
and test the 307-byte copy helper alongside its caller.

## Reproduce

Run in the repository root on the authenticated inputs. Python 3.12.14,
Capstone 5.0.7, pyelftools 0.33, macOS arm64, rustc 1.95.0
`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2, Linux x86-64 target.
The version check needs the unpacked local releases named in versions.py.
Use make fde-index if the checked index is absent. The four Python replays are read-only. Both build directories must be new.

```sh
p=research/work-items/RE-002-i11389-pair23-B-vendored
python3 -B "$p/audit.py"
python3 -B "$p/xrefs.py"
python3 -B "$p/versions.py"
python3 -B "$p/check_probe.py"
sh "$p/build.sh" work/i11389-clone-a
sh "$p/build.sh" work/i11389-clone-b
python3 -B "$p/check_probe.py" work/i11389-clone-a/objects
python3 -B "$p/check_probe.py" work/i11389-clone-b/objects
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records verification. The replay flips a fixed bit
in each of 97 archived/current comparisons and each of four aligned probe results.
The scripts reject mismatched hashes, extent drift and changed comparisons.
Rust builds use the locked offline cache and the existing SeqMap 2 allocator
wrapper, first 89 lines, SHA-256
`6aa4791a47fe16446375d0a7bf61d17473946bc13c811304b2e4049eec50c735`.
ThinLTO, release optimization 3, overflow checks, saved temporaries and an
intentional no-op linker retain compiler objects only. Neither a linked
executable nor target execution is needed. No registry, gate or generated
catalogue changes are included.

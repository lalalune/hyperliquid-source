# RE-009 / #3910 · Fourteen Foundation functions called by Storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `a75b51a99d25661bbe74bc854e1bbaf11841283f`. Static analysis only.
Neither the node nor the compiler probes ran.

| Start | Role indicated by the compiler and references | Prior equal | First prediction | Final equal | Fields |
|---|---|---:|---:|---:|---:|
| `0x1426dc0` | Alloy Header hash_slow | 446 | 470 | 470 | 12 |
| `0x21def40` | Serde MapDeserializer end | 136 | 158 | 158 | 9 |
| `0x2823920` | Vec IntoIter drop | 188 | 204 | 204 | 9 |
| `0x4199e30` | MessagePack serialize_bytes | 323 | 330 | 332 | 4 |
| `0x44e5db0` | Slice concat | 389 | 397 | 397 | 9 |
| `0x1531e30` | String contains | 1,152 | 1,186 | 1,186 | 12 |
| `0x159fca0` | MIME ASCII comparison | 309 | 321 | 321 | 3 |
| `0x241ec10` | Debug through a reference | 266 | 296 | 296 | 8 |
| `0x270b640` | Visitor visit_some | 80 | 102 | 102 | 6 |
| `0x27151c0` | Visitor visit_byte_buf | 120 | 140 | 140 | 5 |
| `0x2722750` | Visitor visit_newtype_struct | 80 | 102 | 102 | 6 |
| `0x5c9b830` | Standard output print | 159 | 205 | 205 | 14 |
| `0x5caa040` | Buffered writer flush guard drop | 72 | 81 | 81 | 3 |
| `0x5c3ed40` | UTF-8 error Display through a reference | 114 | 137 | 137 | 7 |
| **Total** | **14 complete FDE extents** | **3,834** | **4,129** | **4,131** | **107** |

The proposal adds 297 raw matches and removes all 340 masked bytes. It rederives
22 existing placements and resolves 85 open four-byte fields. No interval or owner
changes. Each row preserves the exact [previous row](previous.json), including the
eight that already had history. [comparison.json](comparison.json) rechecks 11
Storage and eight dependency references from the integration ledger by decoding the
caller from its FDE start. These include 13 direct calls, five calls through
RELATIVE slots and one LEA. Offsets below are decimal unless prefixed by `0x`.

## Evidence separation

[inputs.py](inputs.py) selects unlinked Rust compiler bytes and relocation triples
from the RE-002 ThinLTO wave 3, wave 4, string, harness-rematch-01 and std
packets. [compiler.json](compiler.json) lists each original record and offset.
Fresh rustc 1.95.0 Linux objects independently supply the UTF-8 formatter and
check the string, print and flush inputs. All fields have four zero bytes.
[verify.py](verify.py) checks the node digest, overwrites all 14 bodies together
before constructing the analysis image and removes their FDE entries from the
search. [predict.py](predict.py) resolves each reference from the other code,
dynamic symbols, slots, data or compiler records and applies S + A − P.
Both all-zero and all-`0xcc` fills give identical results.

**Limits on blinding.** Scope and compiler record selection were known. While
checking how to compile the string probe I saw a comment in the earlier
str-contains-ranged harness naming its two callers and `0x15322e0` as
`next_match`. The algorithm derives the address independently from four
candidates. The second serializer prediction used failure feedback as detailed
below. The [isolated Linux replay](isolation.log) reproduces both predictions with
only the listed scripts and unlinked records plus the digest-checked artifact.
It has no registration labels, prior evidence packets, linked candidates, saved
predictions or comparisons. This establishes reproducibility of the inputs and
rules. It cannot establish that a human had no prior knowledge.

The [first freeze](first-prediction.json) had SHA-256
`71b22372580363849b1ec3d575a3e7fc21ea6fc64a56c48bbe70ec8c5bfbfdc6`.
[first-prediction.log](first-prediction.log) and [cc.log](cc.log) precede
[first-comparison.log](first-comparison.log). Thirteen full bodies and 106 of
107 fields agreed. The comparison reported one failing field at
`0x4199e30+45` and counts, without displaying the stored displacement.
The [revised prediction](prediction.json) has SHA-256
`a61c43734db9360e0d7cc4db906914f46798d482bd787a3675248c03d7c34bc5`.
[prediction.log](prediction.log) records the six alternatives examined before
[second-comparison.log](second-comparison.log). The final replay checks both
freezes, including the two differing bytes at +45 and +46.

## What distinguishes the placements

* **MessagePack.** Storage caller `0x3916360` also uses `0x41c6110`. This
  family shares marker `0x3d52310`, reserve `0x43bd910`, grow `0x43bd550`
  and the memcpy import. The first rule required a 410-byte Bin8/16/32
  writer. It selected `0x41c5b90`, which takes an owned vector. The unlinked
  caller instead dereferences its writer once before reading length at +16.
  [receiver.py](receiver.py) tracks this register path and compares it to
  typed [owned and borrowed Rust calls](writer.rs). Across three configurations
  the call and its referenced length routine agree on the indirection depth.
  Removing the extent restriction leaves six candidates with the marker family,
  thresholds 256 and 65536 and markers 196 and 198. Only `0x41c5d30` combines
  depth one with the right marker and reserve. It also uses the expected grow
  routine. This changes only +45. The register check follows these straight-line
  instruction sequences. It is specific to these objects.
* **Snapshot visitors.** `0x1fba100` calls the three visitors at +302, +2996
  and +264. Its +69 and +3568 select table `0x6438098`, whose +24 method uses
  `struct variant FileSnapshotRequest::L4Snapshots`. Its +85 and +3584 share
  the invalid-type path. For each visitor 81 disjoint controls differ outside
  relocations only by a result tag of 1 or 54 in place of 2. All use their
  own caller's expectation and invalid-type function. The 61 and 20 cases
  segregate by the caller's vector specialization. That relationship selects
  the child even when a majority alone would be ambiguous.
* **Iterator and map.** Of 811 disjoint direct references to the iterator,
  513 co-use a matching vector and all 513 identify `0x282a5e0`. Its ordinary
  and unwind edges select `0x2780900`. Only pair drop `0x27757b0` repeats
  this child at +8, +27 and +42. Both disjoint iterator copies obey the rule.
  All 272 map callers share `0x21d8eb0`, two also use a different drop,
  and 271 each use length error `0x2cf1300` and this iterator. The snapshot
  parent confirms all three choices and +4184 and +3760 distinguish contiguous
  map and sequence records among three copies of the serde de.rs metadata.
* **Header.** `0x2a92a50` and `0x2b7b580` independently select vector writer
  `0x63f44f0` among 14 tables and encoder slot `0x64df888` for `0x1427910`.
  Its +24 points to a length routine with eleven header.rs locations at lines
  296 through 333 immediately before the writer table. The callers' standalone
  digest and three disjoint routines agree on the two library roles. The latter
  three share a state.rs panic site at line 113 column 40. Imports, cleanup and
  unwind edges are checked separately.
* **String and concat.** The split caller `0x1534ff0` calls just one of four
  matching searchers. Ten of eleven SIMD helpers have six visible calls each.
  The remaining one, `0x15399f0`, directly precedes the aligned 475-byte
  TwoWay helper called by that searcher. One of six pattern Locations lacks a
  visible LEA. For concat one of 27 accum.rs line 204 Locations lacks both a
  LEA and a RELATIVE slot. The caller's reserve agrees with the MessagePack
  family, with two disjoint concat copies confirming the co-use rule.
* **ASCII and Debug.** A disjoint MIME peer selects aligned vectors of repeated
  191, 25 and 32. Two 519-byte adapters use parallel Debug tables at +257.
  The second table identifies a disjoint 296-byte counterpart. Two 299-byte
  reference formatters shift all eight fields by three bytes, identify
  `BookOrderKey` and agree with the adjacent numeric formatter on this side.
  The historical generic Debug symbol alone does not identify the nominal type.
* **Output and error formatting.** std initialization, cleanup and stderr
  transfer shared symbols, including two references 56 bytes apart into the
  same static. The compiler's 457-byte write_fmt has no whole match. Two
  442-byte adapters instead differ only at +174, with tables 48 bytes apart.
  Seven suffix calls agree and the stderr caller identifies its own adapter.
  BufGuard drop selects one of 14 slice Locations, memmove and slice_index_fail.
  MessagePack's invalid UTF-8 caller at `0x5c3ee30` takes the Display address
  at +242. Two unique literals and compiler symbol transfers distinguish usize
  slot `0x64df6c8` from u64 slot `0x64e0a98` even though both resolve to
  `0x1689420`.

The residual choices assume the otherwise unused copies belong to the withheld
callers. The search checks E8/E9 and RIP-relative LEA candidates by decoding
from disjoint FDE starts. It does not count every possible indirect reference,
unwind-free function or dynamic path. These are static placements with no
claim of unique source recovery or component completion.

## Checks and limitations

The [Mac](offline.log) and [Linux](boat09.log) replays agree, including the
proposal digest. Every one of 553 alternative placements, 107 displacements
shifted by one, 4,131 individual byte flips and twelve corruptions of outside
evidence is rejected. [placed.bin](placed.bin) contains only compiler sections
after applying the predicted fields. [comparison.json](comparison.json) gives
the exact slices, observed operands, prior masks and alternative failures.

Four functions have compiler unwind matches, five have identical frames from
disjoint peers, and three agree across their visitor tag controls. For Header
and serialize_bytes the main comparison independently establishes only FDE
extent. [stack.py](stack.py) adds a **post-comparison consistency check**.
It decodes the measured CFA programs and checks all 26 stack transitions and
ten saved registers against the unlinked instructions. Header has two protected
ranges ending at the encoder and panic returns, with a shared cleanup at +436.
The serializer has no LSDA and its trailing block jumps back to +241.
[stack.log](stack.log) retains the five rejection controls. Neither case has
an independently rebuilt whole compiler frame here. No unwind or data interval
is proposed.

## Offline replay

From the repository root, use Python 3.12, Capstone 5.0.7 and the pinned
artifact at `artifacts/node/115/hl-node`. The historical check needs Git
history. [INPUTS.sha256](INPUTS.sha256) covers files from the pinned baseline.

```sh
p=research/work-items/RE-009-i3910-link41
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/baseline.py"
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py" --isolated-prediction --export work/link41-freeze
cmp "$p/first-prediction.json" work/link41-freeze/first-prediction.json
cmp "$p/prediction.json" work/link41-freeze/prediction.json
python3 -B "$p/verify.py" --propose work/link41-proposals.json
python3 -B "$p/stack.py"
```

For the optional probe rebuild use Linux x86-64 rustc 1.95.0 with LLVM 22.1.2,
binutils, fresh output directories and the account visitor's offline dependencies.
[build.log](build.log) and [writer.log](writer.log) record versions, symbols and
digests. The writer run reused the visitor's existing release dependency archives.
The first prototype of the UTF-8 probe gave E0308 for a too-general inner
reference lifetime. The current function pointer specifies the inner lifetime.

```sh
PYTHONPATH=tools bash "$p/build.sh" work/link41-probe
cmp "$p/probe.json" work/link41-probe/probe.json
bash research/work-items/RE-009-i3910-account-visitor/build.sh work/link41-account
PYTHONPATH=tools bash "$p/writer.sh" work/link41-account/target/release/deps work/link41-writer
cmp "$p/writer.json" work/link41-writer/writer.json
```

The first two writer configurations use rmp 0.8.14 with one and sixteen codegen
units. The third recompiles rmp 0.8.15 and rmp-serde 1.3.0 from the vendor tree
with sixteen units, retaining compiler objects and skipping final linking.
They use serde 1.0.230, while wave 3 w3cs used 1.0.229. These probes corroborate
the receiver relationship only. They do not reproduce the 332-byte caller or
977-byte callee. No byte credit is taken for those probe lengths or any
of the other unregistered callees.

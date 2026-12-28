# RE-001 #3906 and RE-002 #11364 | Owning ordered map merge

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `a4ad5d854ba7c886cf2b2ec0a3f048c1c82c311d`.
The [earlier comparison](../RE-001-node115-l1map-absorb/) left the
3,328-byte instance open. Can the same 88-byte row layout explain
both instances, including cleanup of a wrapped ring?

## Result

Addresses are ELF virtual addresses and ends are exclusive. The 12,999-byte
function starting at 0x29a6b90 calls the first merge at 0x29a7e97 and
0x29a8b23. Both E8 targets are checked. Each symbol spans the full FDE.

| Code | Model | Raw bytes equal | Equal after placement | LSDA bytes equal |
| --- | --- | ---: | ---: | ---: |
| 0x2cf8f20..0x2cf9c20 | rows | 3,191 | 3,328 | 153 |
| 0x4d52b60..0x4d537db | retained | 3,071 | 3,195 | 153 |

Only the first row adds a code window. The [unwind ledger](results.tsv)
includes both merges and two helpers at 0x26dcb60 and 0x2de2350.
Only the merges belong to the provisional list of 5,247 functions.
All four match the CIE, personality, range, CFA program, LSDA and
type list under the repository comparison. No trailing bytes were removed.

## Observations and model

The first merge scales an index by 88 at +0x14f. On the tree path, keys
are read from +536 at stride 40 and values from a separate array at
stride 48. The model orders a byte string by content, then a u64, and
moves a four-state value that can own another byte string. The branch
at +0x1a9 tests for the end marker 4. A small tree becomes a ring before
insertion. Replacement at 64 rows preserves the ring. A missing key at
that size promotes it. The model checks the resulting order against
BTreeMap in [behavior.rs](behavior.rs), including occupied and vacant
entries, both sides of 32, and wrapped input and destination buffers.

The key distinction at +0xab5 is a load of ring capacity into r12.
The normal and exceptional release paths reuse that register to compute
the allocation size at +0xb26 and +0xbaf. In the [rows model](rows.rs)
promotion consumes a transparent iterator over the ring. It forwards
next and size_hint and uses the default fold. This changes which slice
operations the compiler shares with ring cleanup. The resulting owning
iterator destructor also matches all 218 bytes outside relocation fields
and its unwind record. Direct collection gives the smaller merge instead.
Keeping the iterator's next method separately reachable in that build
preserves the 3,195 code bytes and reduces the CFA program from 72 to
68 bytes. The direct control's four extra zeros are checked and retained.

The Rust names, types, reason for the compiler's choices and original
iteration strategy remain inferences. Several forms of forwarding next
gave the same merge in exploratory builds. Neither unique source recovery
nor a unique build configuration follows.

## Placement and limits

[records.json](records.json) contains the raw symbols, code, relocation
offsets and kinds, frames and root operands for all three builds.
Each merge uses 18 PLT32, 13 GOTPCREL and four PC32 fields. All use
addend −4. The replay places the displacements at the observed addresses
in DESTS and COMMON and compares entire bodies without masks. It checks
the linked slots and imports, the resume stub, both copies of the
20-byte bounds message and the 24-byte Location, including its pointer
to `base/src/l1_map/entry.rs` at 0x4402cd, line 64, column 17.

The first merge references nine distinct local helper symbols. Seven
also match outside their own relocation fields and have exact frames.
For those comparisons the only masks cover four-byte relocation fields
and any applicable linker instruction relaxation verified by the shared
comparator. The promotion helper at 0x239eff0 is 468 bytes here versus
469 in #115. Ring insertion at 0x24bc590 is 311 versus 312. Both
destinations are fixed from #115. The next comparison should isolate
their code generation while preserving the merge. Transitive operands,
indirect cleanup callbacks, crate identity and full link layout remain
open. No gate change.

## Reproduce offline

Use a fresh output path under work from the repository root. The build
uses the existing locked map harness, Rust 1.95.0, nine codegen units,
ThinLTO, optimization level 3, checked overflow and v0 symbols. It remaps
the base source directory to the diagnostic prefix above. Only the two
local Rust test binaries run, using the system allocator. All comparisons
of captured code are static.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-absorb
out=work/absorb-115
bash "$p/build.sh" "$out"
python3 -B "$p/replay.py" --objects "$out"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_absorb_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) records two clean builds, the stored replay
and corruption checks. The controls alter the register load, field
addends, diagnostics, helper identities, exception data and CFA padding.

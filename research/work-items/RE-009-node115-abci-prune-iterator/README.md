# RE-009 #3923 · ABCI consuming height iterator cleanup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
These four `abci` windows are compiler-generated Rust core drops.
They replace the 80-byte row cases from [the owning iterator packet](../RE-009-node115-abci-owned-iterator-drop/README.md).
`prior.json` retains their original `fp-abci.json` entries at
`f4eb8f890eb059f72067a864883f7c9d5e20b30b`. The replacement shard keeps
their IDs and stores each prior record under `prior_candidate`.
The fifth, 96-byte row case at 0x2931d00 remains in its original shard.
All addresses below are virtual, and ends are exclusive.

## Finding

Each prune routine has two different cleanup calls. The one at +0xa28
drops the intact height map, as reported in
[the earlier map packet](../RE-009-i3923-abci-l1map-drops-wave7/README.md).
The call at +0x9e9 drops the **remaining iterator**. At offset +11 the
callee compares a 32-bit tag against 2. The other branch tail-calls a
tree iterator drop. For a deque it reads capacity, pointer, head and
remaining length at +8, +16, +24 and +32, computes two contiguous spans,
and drops 80-byte rows in each. It frees capacity × 80 bytes if allocated.
The first slice's landing pad still drops the second slice before freeing
the backing storage.

| Prune | Iterator FDE | Map drop | Tree helper | Slice helper | Raw bytes before placement |
|---|---|---|---|---|---:|
| 0x28ac490 | 0x2931280..0x2931372 | 0x2930f20 | 0x2484180 | 0x24b0c20 | 210/242 |
| 0x28aced0 | 0x2931790..0x2931882 | 0x29315e0 | 0x2483f20 | 0x24b2000 | 210/242 |
| 0x5376540 | 0x53dab20..0x53dac12 | 0x53da7c0 | 0x5252bc0 | 0x57ddf80 | 213/242 |
| 0x5376f80 | 0x53db030..0x53db122 | 0x53dae80 | 0x52546f0 | 0x57df480 | 213/242 |

## Source and binding evidence

The [prune interpreter results](../RE-009-i3923-hash-signature-prune-115/README.md)
establish the height split and candidate lookup. The 80-byte deque rows
fit a u64 height followed by 72 bytes holding a candidate map and a
selection with a 32-byte digest. Each 96-byte candidate row holds a
32-byte key and two maps. In the tree helper's callee 0x24829f0 the nested
deque strides are 104 and 96, with leaf allocations of 0x488 and 0x400.
The second map supplies 20-byte keys. The first key and the non-dropping
72-byte payload are layout inferences. The exact field types and the
meaning of the first map are unresolved.

`iterator.rs` monomorphizes the independent Rust hybrid map from
[the bridge split harness](../RE-011-i3917-bridge-fde-wave7/bridge_w7_harness/base_stub/src/lib.rs).
It exposes the split and cleanup functions for code generation. Two clean
builds produced identical full functions, relocations, symbols and normalized
unwind records. The 309-byte map drop and 1,276-byte split from the same build
also match all four previously registered counterparts outside their RELA
fields. Their CIE, CFA and LSDA checks pass. These are cross-checks only.

The 242-byte object function and its 309-byte sibling reference the same
eight symbols in the same order, including the compiler-generated hashes.
The verifier reads the sibling at the prune's +0xa28 call and checks its
registered digest. It resolves the tree and slice destinations from the
sibling's rel32 fields at +0x96, +0xbe, +0xc9 and +0x10b, and validates
their full helper FDEs and [existing registrations](../../byte-windows/harness-rematch-05.json).
Normal parent cleanup and both calls in the split independently confirm
the tree destination. The parent also confirms all three slice references.
The other fields use the unique GOT entries for the registered
`_rjem_sdallocx` and `panic_in_cleanup` bodies, and the PLT entry for the
`_Unwind_Resume` jump slot from the dynamic symbol table.

The resolver excludes the four iterator ranges when reading supporting
functions. It computes each displacement as S + A − P using compiler
addend −4 before comparing the four resulting bodies with the target.
`compiler.json` preserves the unlinked functions and every original RELA
field. Each iterator has five PLT32 and three GOTPCREL fields.
`records.json` preserves the destinations and raw differences.
`placed.bin` contains the four independently placed bodies.
Before placement 846 of 968 bytes agree, including all 840 bytes outside
relocations. After placement 968 of 968 agree with zero masks. Normalized
CIE, CFA, personality, LSDA and type entries agree for all four. Absolute
unwind pointers and the enclosing ELF are outside this result.

## Reproduction

Run from the repository root on Linux x86-64 with cached dependencies
from the locked ABCI drop harness, Rust 1.95.0 (59807616e, LLVM 22.1.2)
and Python 3.12.3. Use two fresh build paths. The script invokes only
independent Rust tests. All target reads are static.

```sh
set -eo pipefail
p=research/work-items/RE-009-node115-abci-prune-iterator
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/vdrop-left
bash "$p/build.sh" work/vdrop-right
python3 -B -O "$p/verify.py" work/vdrop-left work/vdrop-right | diff -u "$p/offline.log" -
python3 -B -O -m unittest -v tests/test_abci_prune_iterator_115.py
```

`--write` on the verifier regenerates the packet outputs and the dedicated
byte-window shard. The build sets opt-level 3, overflow checks, ThinLTO,
16 codegen units, inlining threshold 225 and import instruction limit 72.
Three Rust tests cover layout, split demotion at 31/32 rows, partial
consumption, nested trees and the release of both wrapped slices using
observable reference counts. All 968 one-bit changes and 32 independently
recomputed call redirects fail the full comparison. The unit tests also
reject wrong field metadata, swapped sibling destinations, truncation and
unwind changes.

No progress gate is requested. The helper registrations describe earlier
layout probes. This packet establishes their call destinations without
claiming recursive byte identity for this build's helper graph. Can the
same row layout reproduce the full 2,619-byte prune, including support
collection and discarded threshold comparison?

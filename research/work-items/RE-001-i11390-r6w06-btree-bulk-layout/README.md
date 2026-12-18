# RE-001 / #11390 / #3929: 0x1d07d00 bulk BTree node layout

Component: foundation / Rust alloc. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`. Final fetched reference:
`c1446297623ca83e9641faea3c001daa96dc109e`; the target and provenance are unchanged
between these revisions. Worker 6's prior branch was preserved; this packet is
on the sole authorized new branch. No shared registry or progress changes.

## Findings

The bounded question was which key/value layouts to compile for the 3,278-byte
insertion lead at ELF VA `0x1d07d00`. Direct `.eh_frame` decoding confirms
`[0x1d07d00,0x1d089ce)`; all bytes decode to instructions. The earlier residual
ledger provided the lead, not the boundary authority. `target.asm` retains the
complete bounded bytes/disassembly and `measurements.json` retains exact anchors.

| Field / size | Observed offset or value | Instruction evidence (ELF VA) |
| --- | --- | --- |
| Parent pointer | `+0` | `0x1d084a0`, `0x1d084fa` |
| Values | base `+8`, stride 88 | `0x1d08436`, `0x1d0843a` and following 80-byte stores |
| Keys | base `+0x3d0`, stride 20 | `0x1d08414`, `0x1d0841f`, `0x1d0842e` (16+4-byte stores) |
| Parent edge index | u16 at `+0x4ac` | `0x1d084fd`, `0x1d0867d` |
| Length | u16 at `+0x4ae` | `0x1d083a9`, `0x1d0840d` |
| Internal edges | base `+0x4b0`, stride 8 | `0x1d07d47`, `0x1d0866f` |
| Leaf allocation | 1,200 bytes (`0x4b0`) | `0x1d08512` |
| Internal allocation | 1,296 bytes (`0x510`) | `0x1d084c3`, `0x1d08550` |
| Allocation alignment | 8 on failure paths | `0x1d088ab`, `0x1d088bd` |
| Node capacity | 11 entries | `0x1d083b0`, `0x1d084ac` |
| Input pair stride | 112 bytes (`0x70`) | `0x1d07e6f`; corroborated in both callers |

The offset arithmetic is consistent: 8 + 11*88 = 976; 976 + 11*20 = 1196;
two u16 fields finish the 1,200-byte leaf; twelve 8-byte edges add 96 bytes.
The 112-byte input pair includes padding. These are storage-layout observations,
not application type names or proof of key alignment.

**Inference:** this is the bulk sorted-input append/build path, consistent with
Rust alloc's `Root::bulk_push`, rather than the generic single-key insertion/split
entrypoint suggested by the issue grouping. It descends via the rightmost edge,
compares adjacent 20-byte keys, drops duplicate values, appends at node length,
climbs full parents and creates a right-hand subtree, then repairs the final
rightmost occupancy against five. The target contains substantial value-drop
code; its nested ownership, niche and concrete type are unresolved.

Two direct callers were independently validated on instruction boundaries:
`0x23b1097` in FDE `0x23b0fb0` (423 bytes), and `0x23b9e01` in FDE `0x23b9d30`
(401 bytes). `callers.asm` retains both complete bodies. Both allocate the same
leaf, construct an iterator with 112-byte pairs, and pass a root record, iterator
and length pointer. Their earlier helper calls are not closed or fully attributed.
The direct-call search does not establish absence of indirect callers.

## Compiled probes and comparison

`candidates.rs` is independently authored MIT code using published Rust 1.95.0
`BTreeMap::collect`. It builds a 3x3 grid: byte-array keys of size 16/20/24 and
u64-array values of size 80/88/96, plus a 20/88 seed containing a `Vec<u64>`.
The latter tests a drop-bearing layout; it is **not** an assertion about the
application value type. The two 20/88 seeds reproduce all six target layout
markers (leaf/internal allocation, u16 length/index, indexed edges and keys).
All eight neighboring size seeds fail that combined marker check.

Rust reorders some neighboring layouts: length offsets are extracted from each
compiled capacity comparison, not assumed to be leaf-size minus two. Thus node
allocation sizes alone are insufficient to identify a monomorphization.

The plain and drop-bearing 20/88 wrapper bodies are 3,453 and 3,290 bytes.
Neither is a full-body match to the 3,278-byte target. They include collection
setup/sorting and inline bulk-build code; **these lengths are not equivalent
function denominators**. Each seed has one exported caller. Ten full-body raw
comparisons yield zero matches; no compiled normalized match or new coverage is
claimed. Two serial ThinLTO builds produce identical `.text` hashes. Compiled
objects and shared libraries stay in ignored `work/`; none are executed.

Separately, all eight target FDEs of length 3,278 were compared to the assigned
body. Three siblings (`0x1d41540`, `0x4cb8a60`, `0x4d140c0`) agree after masking
164 bytes: only direct-call immediate operands and RIP-relative displacements.
The other four equal-size FDEs do not agree. Relative to the assigned body, the
three siblings have 3,156 / 3,125 / 3,126 raw-equal bytes respectively. Internal
branch displacements, layout constants and opcodes are never masked. This is
binary-to-binary structural evidence, not reconstructed-source equivalence.
The 36 calls, mask spans, raw-equal counts and body hashes are retained in JSON.
Call-target and data identity remain open even for masked-equal siblings.

## Replay and verification

From repository root on the authorized Linux checkout:

```sh
python3 research/work-items/RE-001-i11390-r6w06-btree-bulk-layout/replay.py
```

Requires existing artifact, rustc +1.95.0, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and binutils 2.42. Exact compiler identity/options/commands are
in `measurements.json`: opt-level 3, overflow checks enabled, ThinLTO,
one codegen unit, save-temps. No downloads, target execution, dynamic loading,
network, Cargo dependency resolution, or whole-node build. Default replay writes
only `work/r6w06-replay/`, compiles serially twice, and compares fresh measurements
to the committed record. `--record` explicitly regenerates packet evidence.

The replay checks target digest, FDE bounds, complete linear instruction decode,
layout instruction anchors, validated direct callers, all eight same-size FDEs,
all ten compiled candidates, and two-build reproducibility. Controls flip the
88-byte stride immediate (detected before and after normalization), flip a declared
call operand (intentionally masked), and reject the eight wrong-size candidates.
These are static controls; no behavioral differential testing was authorized.

`make doctor verify` passed at the base; Ghidra is unavailable, so this packet uses
binutils/Capstone/pyelftools. Final checks are in `checks.json`. Full suite and
catalogue are coordinator-owned. No inventory/literal interpretation was used,
so `make reproduce` was not required. Initial development failures are preserved
concisely in `development-failures.txt`; their causes were corrected, not bypassed.

## Remaining gap

No gate is requested. Actual key/value types, drop-helper closure, allocator and
panic-data identities, ABI closure and whole-ELF equivalence remain unproved.
Next: reproduce the two-user codegen context (both observed callers share this
helper), recover the value's nested drop layout, and compile that shape before
comparing a matching standalone bulk helper. A grid over plain sizes alone will
not explain the target's large duplicate-discard path.

# RE-010 #3925: complete lower creation vacant-entry helper comparison

Component: vaults, creation ownership. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f09890` on `codex/verified-round8-29`; prior worker branches preserved.
New checker and evidence: MIT. No shared files or gates changed.

## Distinct question and result

The lowest-address unresolved creation caller in this worker's result-footprint
packet is `0x2c3d6a0..0x2c3e8ae`. Its direct edge at `0x2c3de09` reaches
`0x26de670..0x26de81c`: a complete 428-byte vacant-entry insertion helper.
This packet supplies its fresh source-backed comparison, including the error
and cleanup tails, exception table, constants and resolved operand identities.
It is dependency code, not newly recovered first-party vault logic.

The upper-l1map-row-drops packet previously listed this lower address in a
21-address discovery line, but retained a comparison only for the upper twin
`0x51f3f50`. Here the lower body, lower call destinations and creation callsite
are checked directly. This is an extension of that known source lead, not a
claim to have discovered the algorithm. The existing licensed Rust probe is
reused without modification; no binary bytes are transplanted into code.
The previous worker commits cover constructor result footprints, hash writes,
lookup borrows and a different IndexMap row image. They do not cover this
BTreeMap helper. The registry and `git log --all` were inspected before selection.
Pre-commit main `862c4a7a05510618ba224eb43b805464bcd01158` adds subaccount append, amount lookup,
error-drop, bracket and ring-growth work; none covers this helper. The reused
source/comparator paths are unchanged. The seed catalogue is empty; actual
FDEs supply the boundaries.

## Source, builds and comparison

Replay builds only `l1map_operations_sweep27` from the existing
`RE-001-node115-upper-l1map-row-drops` Cargo project, twice in different fresh
ignored `work/` directories. It uses the existing lockfile and dependencies,
Rust 1.95.0, release ThinLTO, overflow checks, `-Csymbol-mangling-version=v0
-Csave-temps`, `--offline --locked --jobs 2`. Neither compiled probe nor captured
node is executed. Its Rust `BTreeMap::VacantEntry::insert_entry` instantiation
uses a 20-byte key and a 184-byte value with a destructor. The value's stand-in
Rust type is `(L1Map<u64,u64>, [u64;19])`; this does **not** identify the original
vault type or establish its destructor semantics.

`observations.json` pins source inputs, tool/compiler identity, complete target
and compiled-body hashes, exact FDE/LSDA coordinates and every relocation.
The comparison denominator is **one complete 428-byte FDE**. All 376 bytes
outside thirteen four-byte relocation fields match fresh compiler output.
All 48 exception-table bytes match. No arbitrary instruction masks, prologue
truncation, synthetic padding or uncompiled stored body are used. The two builds
must agree in body, relocation descriptions and exception table. This is
relocation-qualified body agreement, not raw-equal linked code or whole-ELF identity.
The report's `raw_equal_bytes` compares the target with the object body whose
relocation fields are zeroed; it is not a linked-executable raw-equality claim.

The 13 fields are actual object-file PC-relative/GOT relocations. Both data
references are compared against source constants, including the BTree node
assertion and `alloc/src/collections/btree/node.rs:670:9`. Imports resolve to
`memcpy` and `_Unwind_Resume`. The lower split call is `0x1caf870`; cleanup calls
are `0x1c5b680` and `0x26ade80`. The allocator slot resolves to `0x6355830`,
allocation failure to `0x141e251`, panic to `0x1680e60`, and cleanup panic to
`0x1680cab`. Resolved addresses are retained separately from instruction equality.
These callees' bodies are **not** compared here, so their transitive identity,
exception behavior and memory effects remain gaps.

## Ownership observations

Addresses are linked ELF virtual addresses. Compact witnesses retain original
instruction bytes with no trailing spaces. All 428 bytes decode, every local
branch lands on an instruction, and the exception table covers the cleanup
regions included in the comparison.

The empty-root path allocates `0x8d0` bytes, initializes the root pointer and
node length, then copies a 20-byte key and `0xb8`-byte value. The capacity check
uses `index >= 11`. Key locations use a 20-byte stride at node `+0x7f0`; values
use a 184-byte stride at node `+8`. Nonempty-root insertion delegates to the
split helper. Both normal paths increment the map count and converge on four
8-byte result stores at `0x26de79d..0x26de7a8`, producing `[result,result+32)`.

At the direct creation call, three consecutive LEAs supply:

| Argument | Caller RSP-relative interval | Role |
| --- | --- | --- |
| RDI | `[0xb0,0xd0)` | 32-byte returned handle |
| RSI | base `0x1a0` | consumed vacant-entry descriptor |
| RDX | `[0x310,0x3c8)` | 184-byte value source |

The result ends `0x110` bytes below the retained creator at
`[rsp+0x1e0,rsp+0x1f4)`, whose identity is inherited from the previous packet.
This closes the **direct result channel** for this insertion edge. It does not
prove that descriptor-owned pointers, the split helper, allocator or destructors
cannot alias that creator. Normal SysV ABI, valid mapped inputs, and appropriate
ownership/disjointness remain assumptions. Source-backed insertion identity
alone does not establish caller authorization.

## Replay and validation

From any checkout path, at repository root:

```sh
python3 -B research/work-items/RE-010-i3925-vaults-ownership-vacant-entry-lower/replay.py
(cd research/work-items/RE-010-i3925-vaults-ownership-vacant-entry-lower && sha256sum -c MANIFEST.sha256)
```

No-argument replay writes only ignored build files and never tracked files.
`--record` is an explicit author-only observation refresh. Existing offline
Cargo cache, Python/Capstone and the pinned toolchain are required; no network
fallback is allowed. Exact outcomes are retained in `offline.log`.

The positive control is the authenticated target. 444 independent in-memory
negative controls cover every unmasked instruction byte (376), every relocation
field (13), every LSDA byte (48), all three caller argument offsets and the call
edge (4), both one-byte FDE boundary shifts (2), and a relocation retargeted to
another valid executable FDE (1). Controls do not rely on the artifact digest to
reject mutations; original files are never patched. Boundary/capacity and copy
length instruction bytes are therefore included in the exhaustive body controls.
These are static comparison tests, not runtime insertion fixtures.

Repository checks: `make doctor verify`, `make reproduce`, and final `make
verify`. Full suite and catalogue updates remain coordinator-owned. No gate or
first-party byte credit is requested. Next: compare the lower split helper and
both value-drop bodies against their actual vault layouts before claiming
transitive creation-frame noninterference or full vault identity.

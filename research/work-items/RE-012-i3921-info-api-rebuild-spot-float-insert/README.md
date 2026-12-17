# RE-012 #3921: close the spot-response floating map insertion

Component: **info-api**, account response construction. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `120f09890` on retained branch `codex/verified-round8-42`.
Resumed work preserves that branch; the available-main overlap check is recorded
in `overlap.txt`. Final fetch and retry failed with an existing `.git/shallow.lock`;
the lock was left untouched. The available tip was `76617aac9`.
No merge, rebase, source mutation or registry update is involved.
Independent MIT analysis of existing MIT Rust; dependency licenses unchanged.
Static target inspection only. No gate or registry changes.

## Result and selection

The complete insertion helper at **`0x2dbeb50..0x2dbef92`** now compares
**1,090/1,090 bytes equal after explicit ELF relocation placement**, with no
masks. Two fresh Rust 1.95.0 builds produce the same unlinked body and relocation
geometry. The previous foundation-relocations-wave2 candidate matched
1,046/1,090 bytes and left 11 operands open. This resolves their comparison destinations:
**44 additional equal bytes, no new covered interval**. The fresh unlinked
compiler body has 1,038/1,090 equal bytes; the 1,090-byte result includes
explicit placement and must not be counted as an unmodified object match. The other two operands
were already bound. The helper itself is foundation-owned; this packet traces
its account-response caller and does not reassign ownership or add byte coverage. This does not establish whole-program identity.

The prior worker-42 subaccount-reader packet left the spot producer
`0x296a390` as a dependency of constructor `0x2cfa630`. This packet follows its
actual direct edge at `0x296c1f2`, immediately after `divsd xmm0,xmm2`, into the
floating map insertion. The higher-address address-map, ring-search and
B-tree-search helpers were already covered, including `0x4556410` and
`0x35bf460` in the alloc registry. The float insertion was a distinct remaining
comparison gap. `git log --all`, current source paths, seed catalogue (empty),
main registry and sharded registry were inspected. Pending worker-42 commits
`ea8ea2bfa` and `aceb64a34` and their implementation files are untouched.

The existing `src/node115-base/src/l1_map.rs` already supplies the implementation;
it is reused unchanged rather than duplicated in info-api. The prior
foundation-map-float harness retains `L1Map<u64,f64>::insert` and an integer
control. The existing source preserves binary64 payload bits, replaces existing
values, and changes between the deque and B-tree representations. No new
business semantics or native type name is inferred from a layout match.

## Evidence and relocation scope

`observations.txt` retains original instruction bytes, focused caller context,
actual FDE records and the complete target-body hash. All addresses are
unrebased ELF VAs; replay maps PT_LOAD segments to file offsets. Complete body
decoding and internal branch destinations are checked in addition to FDE bounds.
The FDE is 1,090 bytes; exception-program and LSDA equivalence are not measured.

`binding-record.json` preserves the previous compiler record and named edges,
without the large per-byte helper difference lists. Replay reads **fresh
ET_REL symbol bytes and actual relocation entries**, checks the original body
hash and all 13 `(offset,type,addend)` tuples, then changes only those four-byte
relocation fields using `destination + addend - relocation_address`.
No captured instruction bytes are copied into compiler output. This is an
explicit placement comparison using previously observed destinations, not
blind linker reconstruction or an unmodified executable identity claim.

The bindings cover:

- Seven direct calls to six distinct helpers: tree-to-vector collection,
  tree iterator cleanup (twice), deque search, vector-to-tree construction,
  deque insertion and vacant tree entry insertion.
- The deallocator and `Option::expect_failed` GOT entries, checked against
  actual `R_X86_64_RELATIVE` addends.
- The 20-byte `Out of bounds access` literal and panic Location. The target
  descriptor refers to `base/src/l1_map/entry.rs:64:17`; the independent source
  refers to `l1_map.rs:165:63`. Replay verifies both descriptors' structure and
  the compiler filename relocation; mapping to target panic metadata is an
  explicit specialization, not source-location identity.
- Two `_Unwind_Resume` calls, checked through the PLT/GOT dynamic-symbol binding.

All six direct helper bodies are rebuilt and checked against their previous
compiler hashes. Target extents and full target hashes are independently read.
Only the deque search is already raw-equal in **this build**. In particular,
the 938-byte tree iterator still differs in control-flow order; this packet
keeps that mismatch. Other packets' exact helper placements are not treated
as fresh equality of these objects. The root's equality does not close the
transitive helper graph, allocator, data layout or unwind behavior.

## Replay and validation

From repository root, no arguments and no tracked-file writes:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-rebuild-spot-float-insert/replay.py
```

Needs the existing offline Cargo cache, Rust 1.95.0, binutils, Python 3,
Capstone and pyelftools. Each run creates a fresh directory under `work/`,
builds dependencies once with `--offline --locked -j2`, then compiles the
unchanged float source twice in distinct directories. The reused recipe uses
opt-level 3, overflow checks, 16 codegen units, PIC and ThinLTO. It never runs
the captured node or compiler harness. Only the five Rust unit tests, now included in replay, execute independently
authored code.

The original harness failed with `--locked`: its retained lockfile predates
current base-crate dependencies. A temporary copy under `work/` uses the
current dependency graph, whose exact lock is `build.lock`; `lock-delta.txt`
records the change. No existing manifest/lockfile is modified and no dependency
is added to the project. The first copied harness also failed because its
relative `#[path]` no longer resolved; replay now resolves that original path
against the original packet directory. Both failures are retained in
`validation.txt`. Source inputs are hash-pinned in `inputs.json`. The original sources and
manifest paths are resolved from the script location, so checkout location is
not a required input. The snapshot rejects source drift instead of silently
substituting newer code.

`comparison.json` records both actual compiler outputs and tool versions;
`placed.bin` is the compiler-produced body after explicit relocation placement.
Both files and the compact original observations are retained in this packet.
Fresh intermediate objects and build logs remain under ignored `work/`. Each build rejects 1,090 single-byte flips,
13 shifted relocation destinations and two shifted boundaries (1,105 controls).
The five existing `map_search` tests pass, including unsigned extremes,
insertion points across ring splits, representation transitions, negative zero
and NaN payload preservation. `make doctor verify` and `make reproduce` pass;
exact commands and logs are in `validation.txt`. Full suite/catalogue are
coordinator-owned. No hosted CI or captured execution is claimed.

Remaining: the source tree iterator's ordering mismatch, additional helper
relocation closure, native panic metadata generation, unwind tables, runtime
adapter integration and full info-api/ELF identity. Next compare the remaining
collection and deque-insertion helper relocations with their complete callees.

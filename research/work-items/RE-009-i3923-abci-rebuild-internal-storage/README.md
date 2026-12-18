# RE-009 #3923: internal history-node storage insertion

Component: abci. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base source: `9c21f0823fa90faa4e4fbad45ffc54163eabf59c`.
Status: independently authored Rust storage helper with static target checks;
no whole-function, native ABI or machine-code identity claim. No gate changes.

## New implementation and overlap

`src/node115-raw-history-retention/internal_storage.rs` implements insertion
of a promoted separator and its right child into one internal history node.
It handles nonfull insertion, every full-node split position, transfer of
keys/digests/child edges, and repair of child parent/index metadata. This is
an implementation gap beyond the logical BTreeMap retention interface.

`RE-009-node115-root-history-internal-reparent` previously checked 15 selected
instructions and described the child-copy loop, but did not implement this
operation or cover nonfull insertion and subsequent repair. That attribution
is preserved. The earlier worker commits `163d0cbc1`, `4aff42dfd` and
`05658c2ce` cover wrappers, map split and leaf storage respectively. Inspection
of `git log --all` and the current crate found no internal storage recovery.
The pending leaf commit changes `lib.rs`; this increment deliberately uses a
new source file and compiles it independently, without touching that pending
module registration. **It is not yet exported through the crate's lib.rs or
joined to the leaf helper.** The coordinator can integrate those interfaces
together after both increments land. No source or evidence from earlier
commits is modified. The catalogue assigns this crate to abci; the seed
catalogue has no inferred address seeds.

## Target observations

Coordinates are linked ELF virtual addresses. `observations.json` checks the
actual FDEs `[0x4c5f1b0,0x4c5fda6)` and `[0x51f32f0,0x51f3414)`, and the caller
instruction `0x51f3338 -> 0x4c5f1b0`. `target.txt` retains instruction bytes
and disassembly only for selected parent CFG regions plus that caller.
These regions are not asserted to be complete independent native functions.

- Parent pointer is at +352; eleven 32-byte digest slots start at +0;
  eleven unsigned qword keys at +360; child index is u16 at +448 and key
  count is a separate u16 at +450. Internal child pointers start at +456;
  the allocation operand is 552 bytes, enough for twelve child pointers.
- Parent selection reads the existing child's parent pointer and index.
  Count below eleven branches to the nonfull insertion path at `0x4c5fa4a`.
  Keys, 32-byte values and the child-edge suffix shift right. The inserted
  right child occupies edge `position+1`. Repair covers that edge through
  the new final edge, including the append case.
- For a full node, vacant positions 0..4 choose old pivot 4; positions 5..6
  choose old pivot 5; positions 7..11 choose old pivot 6. The old pivot's
  key and all 32 digest bytes are promoted. This is not uniformly the median
  of the twelve entries after insertion.
- The suffix moves to the new right node. There are **one more child edges
  than moved keys**. Its parent pointer is initialized to zero. All moved
  children's parent pointer/index pairs are first repaired. Insertion into
  the selected half then repairs the inserted and shifted child edges.
- The count, parent-pointer and child-index stores have different widths and
  offsets. No child payload, child count or child padding is changed by repair.
  Existing parent metadata and inactive storage beyond the written ranges
  remain untouched.

The copy slot `0x64df508` resolves to `memcpy`, and overlapping moves use
`0x64df568`, resolving to `memmove`. Register calls in the nonfull block
inherit the memmove slot loaded at `0x4c5fa94` (rbp, then rax/r15); the full
block loads it at `0x4c5f7a0`. Allocation slot `0x64df480` has ELF RELATIVE
addend 104159280. These relocations and direct/indirect CFG edges are retained
in JSON. Allocator body, interposition and exceptional exits remain unproved.
Upward propagation leaves the selected region at `0x4c5f510`; root growth and
its allocation path are outside this implementation.

## Adapter assumptions

Addresses are opaque IDs resolved through a map of 456-byte child prefixes,
not dereferenced host pointers. Children can be leaf or internal nodes; this
helper touches only the common metadata prefix. Input keys are unique and
unsigned ordered; child IDs are distinct, nonzero, present and distinct from
both parent IDs. Existing unaffected child backlinks must already be valid.
The vacant position must agree with adjacent keys. Invalid inputs are rejected
before mutation; these checks and Error variants are safe-adapter policy,
not recovered native panic/error behavior. Values are opaque digests.

Only one parent level is modified. The caller supplies a distinct right-parent
ID, owns any actual allocation, and must propagate a returned promotion.
New-right unused bytes are zeroed here but unspecified in the target; tests
compare only its initialized fields. No native allocator failure, aliasing,
pointer ownership, root replacement, insertion return ABI or whole-map
integration is claimed. Source is independently authored MIT Rust; no captured
machine code is compiled or transplanted into the implementation.

## Reproduce and results

From repository root, without arguments:

```
python3 research/work-items/RE-009-i3923-abci-rebuild-internal-storage/replay.py
```

Requires the authenticated target, Python with pyelftools and Capstone 5.0.7,
and rustc/cargo 1.95.0. The replay writes only ignored `work/` and Cargo output,
never tracked source or evidence. It verifies the target digest, FDEs, recorded
ranges and disassembly, CFG edges and relocation records. Eleven changed
operand controls are rejected independently of the outer digest guard.

`offline.log` preserves exact build/check output and source/build hashes.
Two optimized builds (`--edition=2024 --crate-type=rlib -C opt-level=3`) of the
actual new source produce identical archives. This is reproducibility, not
raw equality with the captured function; raw/normalized machine-code equality
has not been measured and no masks or byte-coverage credit are proposed.

The two packet tests cover 234 insertions (all sizes 0..11, every vacant
position, three unsigned key regions), all 32 digest bytes, edge order and
backlinks, promotion, parent metadata, inactive left storage, and preservation
of child payload/count/padding. Eight invalid-input cases reject atomically.
Independent expected merged sequences are partitioned using a target-derived
promotion-rank table; these are static expectations, not captured runtime
outputs. Three compiled source corruptions (wrong pivot, missing extra edge,
and shifted backlink index) all fail the full position/payload/backlink test.
The existing five retention crate tests also pass with `cargo test --offline
--locked --manifest-path src/node115-raw-history-retention/Cargo.toml -j2`.

`make doctor verify` passed; verbose output is retained under
`work/round7-final-doctor-verify.log`. No inventory/literal interpretation or
changes were made, so `make reproduce` was not needed. Full suite/catalogue
checks belong to the coordinator. No captured node/visor code was executed
or emulated, and no public runtime services were used.

Before commit, fetched origin/main at `6668ecc362b0309e9f614cc91c16b83df7a8d340`;
there were no changes to this crate relative to the base. No merge/rebase.
Next: join the pending leaf and new internal storage APIs, recover root growth
and multi-level propagation, then validate the complete insertion owner path.

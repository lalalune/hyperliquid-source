# RE-010 · #3924 · Removing a display name from a tree

**One new 501-byte Rust alloc candidate** on the timed and recording
`action-dispatch` path. Can the same Rust build reproduce both the hybrid
map removal and the previously short tree routine at `0x51d7a30`, including
the decision to release the old root? Both full functions match after
placing the compiler relocations. No new first-party bytes or gate change.

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout and source base `08e782023b18634e8586235b0457bd5b641c9e5c`.
The shared checkout advanced to `ef454c50bbe6b43fa98e6cfd9f8f56bbe962335c`
at the [live check](overlap.log). The four pinned inputs stayed available.

## Scope and prior work

- The [entry census](../RE-010-node115-link-admission-pair/README.md)
  already covered the issue's wrapper lead. Rechecking the live index
  and 1,115 shards against the 184 inventory entries gave 380,552 bytes,
  370,328 raw equal and 368,032/368,032 equal outside recorded fields.
  No registered interval intersected `[0x51d7a30,0x51d7c25)`.
  The catalogue supplied no inferred address seeds.
- The [display cores](../RE-010-node115-m-action-dispatch-a/README.md)
  and [pair A](../RE-010-node115-i3924-pair-a/README.md) already compared
  the callers. Pair A used a separate tree adapter and its callee was
  331 bytes. The [sysroot residual census](../RE-002-node115-sysroot-residual-census/residual-verdicts.json)
  left this address undetermined. The earlier issue A/B effects, pair B
  router cleanup and intervening RE-026 two-map wrapper cover other sites.
- [candidate.json](candidate.json) contains only the new callee, tagged
  `dependency: rust-alloc`. The previously compared 823-byte parent is
  excluded even though absent from the live registry. Both lower functions
  were already registered. No shared source, registry or progress edits.

## Reproduce

From repository root on Linux x86-64 with Python 3.14.10, Capstone 5.0.7
and installed rustc 1.95.0 (59807616e, LLVM 22.1.2) run

```sh
p=research/work-items/RE-010-node115-i3924-step2-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

[verify.py](verify.py) checks the retained output byte for byte. Initial
capture used the same command with `--record`. The source and evidence
hashes in [records.json](records.json) select four input files. If a file
changes, replay reads that file from the base commit with `git show`.
It needs no particular current HEAD, live registry or older candidate file.
A separate check of pair A's full inputs list found drift in the prior
display candidate JSON. The unchanged pair A records provide the historical
comparison here. [overlap.log](overlap.log) preserves the separate, time-specific
registry check and command. Future registrations may change its result.

[rows.rs](rows.rs) retains `L1Map<[u8; 20], String>::entry`, its direct
`remove` and `BTreeMap::remove` in the same build. It uses the existing MIT
[hybrid map](../../../src/node115-base/src/l1_map.rs) and compile-only
[allocator driver](../RE-001-node115-l1map-payload-inserts/driver.rs).
Direct rustc invocations build two rlibs per trial, edition 2024, opt-level 3,
PIE, overflow checks on, v0 symbols, linker-plugin LTO on the input crate,
inline threshold 275 and import instruction limit 100 on the driver.
The verifier gives the complete commands. One CPU, serial builds in
`work/i3924-step2-a/`, installed sysroot only, no Cargo graph. New material
is MIT. Rust library code retains its [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [license](../RE-002-node115-std-census/rust-LICENSE-MIT).

## Evidence

- Change types: non-ui
- Test results: [validation.log](validation.log) records two identical final
  builds, a negative build, 6 Rust tests and 517 rejected comparison controls.
  Repository-wide checks belong to the coordinator. Live PR counts were
  unavailable offline. No submission.
- Proof of change: With eight codegen units the direct base map inlines the
  search, producing 1,175 bytes. Its separately emitted tree method matches
  the earlier 331-byte hash and calls `OccupiedEntry::remove_kv`. Five units
  keep the direct call to the tree method and inline the occupied operation
  inside that method. The call to `remove_kv_tracking` remains. The parent
  has the prior unplaced bytes but its first relocation now names the exact
  501-byte method in this build. Both untrimmed negative bodies and their
  fields are in `control8`.
- Runtime logs: Only the authored Rust tests ran. The captured ELF was read
  statically. [target.tsv](target.tsv) decodes the entire new FDE.
  [remove.hex](remove.hex) is unplaced compiler output.

All addresses are ELF VAs before load bias. Subtract 0x1000 for these text
file offsets. Replay follows the actual `.eh_frame_hdr` pairs to PC-relative
FDEs, checks their lengths, decodes every instruction and checks local branch
destinations. The action 19 paths use the following direct calls.

| Copy | Wrapper and call | Core and zero-length call | Map offset |
|---|---|---|---|
| Timed | 0x5510610 at 0x5510d53 | 0x560d850 at 0x560d8e3 | 0x3f88 |
| Recording | 0x55301a0 at 0x55308e3 | 0x560d4f0 at 0x560d583 | 0x4af8 |

Both reach 0x4ddd750. The large representation passes the tree at map+8
to 0x51d7a30 at 0x4ddd789. The search reads a 16-bit count at node+0x1ee,
compares 20 bytes per key from +0x110 and descends through +0x1f0. No root
or a leaf miss writes the high-bit-only absence word. A hit calls 0x4d348f0
at 0x51d7b38 and decrements the tree count at +16 once.

The `root_flag` record follows RDX from the initialized stack byte at +15
through 59 decoded instructions up to the two possible first calls in
0x4d348f0. Neither path overwrites RDX. At 0x4d28641 the leaf method saves
it at stack+0xc8. During rebalancing, the no-parent branch at 0x4d28ced
and zero-count test at 0x4d2917c lead to the byte store at 0x4d2918d.
When set, 0x51d7b50..0x51d7ba4 installs the first child, decreases height,
clears its parent and releases 0x250 bytes. The caller then tests the new
length against 32. Root collapse and conversion to compact storage are
separate decisions.

## Implementation and comparison

| Function | Extent | Raw equal | Outside fields | Fields | Placed equal | Allocation |
|---|---:|---:|---:|---:|---:|---|
| 0x4ddd750 hybrid remove | 823 | 793 | 787/787 | 9 | 823 | prior |
| 0x51d7a30 tree remove | 501 | 461 | 461/461 | 10 | 501 | new dependency |
| 0x4d348f0 track removal | 758 | 750 | 750/750 | 2 | 758 | prior |
| 0x4d28630 leaf removal | 3,106 | 2,986 | 2,986/2,986 | 30 | 3,106 | prior |

New denominator 1, raw-equal 0, relocation-qualified only 1, unmatched 0.
The outside-field metric excludes only four bytes per compiler RELA.
Placement masks nothing. It uses signed `destination - 4 - field_va` with
observed #115 bindings. The ten new offsets below are decimal.

| Offsets | Kind | Referent |
|---|---|---|
| 64 | GOTPCREL | memcmp slot 0x64dfb50 |
| 265 | PLT32 | remove_kv_tracking 0x4d348f0 |
| 365, 489 | GOTPCREL | release slot 0x64df4a0 to 0x635de30 |
| 432, 454 | PC32 | Locations 0x64a36d0 and 0x649a528, entry.rs 614:42 and node.rs 618:9 |
| 438, 465 | GOTPCREL | unwrap and panic slots 0x64df830 and 0x64df730 |
| 447 | PC32 | height assertion at 0x913418 |
| 497 | PLT32 | unwind PLT 0x63f0a50 through 0x64ee178 |

Literal bytes, Location data, relocated path strings and dynamic slot
bindings are checked. CIE 0x103d604, FDE 0x132e37c and LSDA 0x395a04
give 121/136 raw and 136/136 after placing the CIE back-distance and
PC32 personality, code and table references. The protected interval
[429,469) selects cleanup at +471, where a nonzero removed capacity
causes release before unwind resumes. No metadata credit.

Each low-bit flip in 501 positions, three wrong extents, one missing and
ten shifted fields, a redirected call and a wrong binding fail. Redirecting
to the real leaf helper passes the masked comparison alone. Three new Rust
tests cover 0/1/11/12 rows, the 31/32/33 boundary and 193 permuted removals
with a flat sorted oracle, misses and allocation ownership checks. In the
12-row fixture the System allocator observer counted one 496-byte leaf
and one 592-byte internal release, with collapse at ten remaining rows.

## Limits

The value's nominal type, original compiler partitioning and allocator
identity remain inferred. Placement uses measured addresses. The Rust
test allocator differs from the compile-only driver. No target runtime,
live data, network, whole-handler or whole-ELF equivalence claim.
Next compare the sibling collector at 0x5b7cf50 from this exact specialisation
against its registered dependency build, including its cleanup bindings.

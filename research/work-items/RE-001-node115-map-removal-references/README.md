# RE-001 · L1Map removal and wide entry on node #115

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906).
Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the compiler, separate calls and data references predict the 265
previously masked operands in these 38 first-party functions?

| Earlier experiment | Functions | Bytes | Equal before | Equal after | Placed | Open |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Direct removal](../RE-001-node115-foundation-map-demotion/) | 22 | 16,668 | 16,117 | 16,450 | 89 | 62 |
| [Wide entry](../RE-001-node115-foundation-map-wide/) | 11 | 6,300 | 6,090 | 6,259 | 47 | 12 |
| [Occupied removal](../RE-001-node115-foundation-map-removal/) | 5 | 2,092 | 1,878 | 2,077 | 50 | 5 |
| Total | 38 | 25,060 | 24,085 | 24,786 | 186 | 79 |

Four wide entry functions now match every byte, at 0x2db0e70 (449),
0x4dc29d0 (931), 0x4dca560 (449) and 0x4dcae10 (690). Those four
require only external bindings and unique helper matches. The 701 additional
equal positions are within existing ranges. Some zero placeholder bytes
already matched. No new coverage, dependency ownership or acceptance gate.

## How to read the evidence

[rebuild.py](rebuild.py) loads the earlier compiler object readers. It groups
all 51 direct roots, eight wide roots and ten occupied controls by the
unlinked parent bytes and ordered field geometry. Every layout in a group
participates, including reversed keys rejected by the earlier subtree
analysis. Each successful placement encodes a new signed displacement
`destination - start - offset - 4` into the compiler stream.

* **80 external references.** Resolve the symbol and relocation kind through
  the pinned [import and GOT bindings](../RE-002-node115-thinlto-external-slots-link/bindings.json).
  Check PLT, memcmp and local GOT identities, including Option versus Result
  for unwrap failure.
* **25 data references.** Search .text for the complete error sequences
  with the appropriate panic calls and message lengths outside all 38
  functions. Check both literals and the three Location records, including
  file pointers and coordinates. The existing occupied-entry source mapping
  supplies `base/src/l1_map/entry.rs` line 210 column 39. Two separate
  nearest functions must agree on the data address. All 79 tree sequences
  and six occupied-entry sequences are recorded. For example, 0x2424e80
  and 0x2425150 identify 0x5ee173 and 0x642fb08 for 0x2424fb0.
* **42 structural predictions.** Hold out the entire caller when collecting
  the destination regions of the same operation from callers in its 1 MiB
  region. Include earlier [lookup](../RE-001-node115-foundation-map-lookup/)
  and [helper](../RE-001-node115-foundation-map-helpers/) calls. Without a
  same-region deletion witness, the nearest two tracking callers must
  agree on a region. Deque cleanup can use the deque copy region. Otherwise
  search all regions when there are no votes. Scan other .text FDEs for
  exact size and bytes after clearing only the helper's compiler relocation
  fields. The union over all layouts must have one address. The region rule
  is an empirical assumption. A helper comparison does not resolve its own
  relocations.
* **39 conditional predictions.** Hold out the operand being tested.
  A separate vector or search operand identifies peers with that same
  call. The peers must agree on the destination for the requested role.
  For ring copies use other measured parents with the same search.
  Search, copy and vector destinations must also be among the compiler
  matches. A vector can use a search only if its shape prediction succeeded
  independently. Eighteen cleanup destinations rely on peer agreement
  alone. Their helper bodies still differ. Conditional predictions depend
  on the joining operand, even when it remains open. Each test is local
  to a field and does not establish independent reconstruction of a whole
  call graph.

**Rejected prediction.** The only matching vector helper in the selected
region for 0x3ce5ff0 +693 was 0x3dba1f0. The node calls 0x3dbf930.
[comparison.json](comparison.json) keeps the failed bytes and unmasked
trial result. This field remains zero and is one of the 79 remaining masks.
[placed.bin](placed.bin) contains only successful placements over compiler
bytes. [previous.json](previous.json) preserves the exact prior registrations.
The tests undo every placement, verify peer links, check the helper bodies,
recreate the rejected trial and corrupt each placed displacement individually.
The +8 redirections are recorded separately.

The three original verifiers still reject literal records.json equality.
Replaying by FDE recovers all 191,754 compiler bytes across parents and
dependencies. [metadata.json](metadata.json) records the changed Rust symbol
hash suffixes and prior IDs, including moves from new to rechecked when
later evidence registered those dependencies. Each changed ID must agree
with the frozen ledger. All other record fields must agree, including
negative controls and source offsets. Both fresh builds produced identical
outputs. The [offline excerpts](offline.log) retain the initial failures.

## Reproduction

From the repository root with the verified artifact, cached locked crates,
Rust 1.95.0 and the repository Python analysis dependencies, choose a fresh
directory under work. The registry input is frozen before the new placements.

```sh
p=research/work-items/RE-001-node115-map-removal-references
d=$(mktemp -d work/map-removal.XXXXXXXX)
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
git show 3dda065c3960161871f02ff6ff5e69ba3f8e4ad2:research/byte-windows.json > "$d/base.json"
for run in a b
do
    bash "$p/build.sh" "$d/run-$run"
    python3 -B "$p/rebuild.py" "$d/run-$run" "$d/base.json"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/$d/test" cargo +1.95.0 test -j2 --locked --offline \
    --manifest-path src/node115-base/Cargo.toml --test map_search --test map_removal \
    --test map_wide_rows --test l1_map_occupied
python3 -B -m pytest -q --tb=short tests/test_map_removal_references_115.py
make doctor verify reproduce catalogue-check
```

Only independently compiled tests execute. The node, visor and Rust probe
drivers stay offline and unexecuted. Untested layouts, other map paths,
unwind data, global data placement, helper identity and whole-ELF identity
remain open.

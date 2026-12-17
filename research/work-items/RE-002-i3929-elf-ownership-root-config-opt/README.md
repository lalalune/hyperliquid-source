# RE-002 #3929: root/config/opt Rust data and relocation closure

Component: elf / RR04 data and executable integration. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `1183c359e`; pre-commit fetched main: `ee38fbde8`.
New source, checker and documentation: independently authored MIT.

## Missing proof resolved

This packet reconstructs **91 previously unimplemented Rust data records**:
the control root, its entire 13-entry first-level dispatch array, the entire
12-entry config array and entire 65-entry opt array. The fresh compiler's
**182 symbolic pointer relocations** agree with the target: **91 name links,
10 child links and 81 handler links**. The material addition is the 101
non-code links, including seven explicit external subtree dependencies;
function bodies already matched elsewhere earn no new credit.

The prior RR04 residual packet already classifies all 69 residual pointers;
this is not another ownership census. The native
`RE-002-node115-jemalloc-source-link/rebuild.py` data-placement check anchors
on function-pointer relocations and compares unrelocated storage, while its
fixup emission covers text. That leaves the name/child links checked here
without an independent source-data relocation comparison.

Preserved worker commit `983a9e36e0f93a7d7a10d0fe23260787a1ee4b56`
(`elf-ownership-indexed-static-trees`) supplies six different indexed
subtrees. Its 45 nodes and these 91 nodes have **zero address overlap**.
Its shared empty-name object is an external here, not rebuilt or recounted.
Earlier arena-index ABI and slot-preparation work is also excluded.
Latest-main diff/search and all-branch commit searches found no intervening
root/config/opt Rust relocation proof. Seed catalogue has no inferred
address seeds; observations use actual ELF relocations and FDE extents.

## Scope and original evidence

All coordinates are original ELF VAs, not rebased analysis addresses.

| Object | VA extent (exclusive end) | Records |
| --- | --- | ---: |
| Root | `[0x64da4c0,0x64da4e8)` | 1 |
| First-level array | `[0x64da500,0x64da708)` | 13 |
| Config array | `[0x64ded20,0x64def00)` | 12 |
| Opt array | `[0x64de2e0,0x64ded08)` | 65 |

`layout.json` records the selected semantic field inventory. `tree.rs`
constructs these objects from names, typed child arrays and declared
function symbols. There are no embedded target bytes, assembly, source-code
copies from the captured binary, or numerical pointer initializers.
Original addresses in symbol names form the explicit placement map.

The observed 40-byte named record has tag 1 at +0, name at +8, count at +16,
children at +24, handler at +32. `Node::named` derives count from a slice;
`Node::indexed` supplies count 1 and a descriptor pointer; `Node::leaf`
clears count/children and supplies a handler. This adds the mixed
named/indexed root construction missing from the prior indexed-subtree build.
The root's arena entry links to the zero-tag descriptor at `0x64de040`,
while thread, tcache, arenas, prof, stats and experimental link to named
arrays. These seven external objects are checked for their expected tags
and named-array counts, but their complete contents are outside this packet.

`observations.json` retains all selected raw data, 24-byte original RELA
records and their file offsets, source symbol/addend plans, all 81 handler
FDE boundaries, and compact consumer disassembly with instruction bytes.
For each source-data field, `R_X86_64_64(symbol + addend)` is compared with
`R_X86_64_RELATIVE(load_base + addend)` at the corresponding target field.
Raw pointer storage is zero; comparing it alone would miss the 101 links.

Executable consumers, observed rather than newly reconstructed:

- Name entry FDE `[0x63a88a0,0x63a8984)` loads root at `0x63a890c`,
  calls resolver `0x636e340`, and obtains a leaf's +32 handler.
- Resolver FDE `[0x636e340,0x636e817)` reads child pointer +24 at
  `0x636e39f`, distinguishes descriptor tags, loads count +16 at
  `0x636e3b8`, and advances 40-byte named records at `0x636e452`.
- MIB entry FDE `[0x63a8ff0,0x63a93ba)` loads first-level array
  `0x64da500` at `0x63a9063`, root `0x64da4c0` at `0x63a906d`,
  compares the first index against root count at `0x63a9098`, computes
  the 40-byte stride, then loads the selected node's children at +24.

Full enclosing FDEs decode without skip-data and their hashes are retained;
only relevant instruction windows are exported. This is not a complete CFG,
caller enumeration or function-behavior proof. The public control-path names
and structural roles are observations; original C source types, exact Rust
ABI signatures for the 81 opaque handler symbols, and build provenance are
not inferred from those names. A u64 tag reproduces observed padding without
claiming that was the original type.

## Replay and checks

From repository root, without arguments, network access or target execution:

```sh
python3 research/work-items/RE-002-i3929-elf-ownership-root-config-opt/replay.py
(cd research/work-items/RE-002-i3929-elf-ownership-root-config-opt && sha256sum -c MANIFEST.sha256)
```

Requires Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, and rustc 1.95.0
(59807616e 2026-04-14), Linux x86-64. No Cargo graph, dependencies or lockfile
are needed for this standalone standard-library data object. Two sequential
fresh compilations use:

```sh
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=2 \
  -C relocation-model=pic \
  research/work-items/RE-002-i3929-elf-ownership-root-config-opt/tree.rs \
  -o work/worker46-root-config-opt/tree1.o
```

Replay writes only ignored `work/` outputs; `--record` is an authoring option.
It authenticates the target and compares live results against frozen evidence.
Two object builds are byte-identical, SHA-256
`58c6a5221492f77edad2c3dd9a27fce5d188df1cfe92e68b98d94da15c9f3784`.
The checker verifies exact symbol extents and undefined-symbol sets, then
compares all 3,640 record bytes and 1,163 name bytes (4,803 distinct bytes).
Both relocation plans are applied independently at bases zero and
`0x700000000000`; all resulting bytes agree without masks. This tests link
arithmetic, not a loader or linked node. Empty name and seven child roots
plus 81 handlers comprise 89 explicitly unresolved symbols.

Eleven controls reject tag/padding/count changes, truncating the last option
field, omitting a relocation, shifting a child one byte, swapping config/opt
children, altering a name, shifting handlers off FDE starts, and **two fresh
mutant Rust builds** with wrong named/indexed constructor counts. Last-array
records, all 65 options, both child kinds and both base values are positive
boundary controls. Original evidence is never modified for a control.

## Verification and remaining gaps

`offline.log` preserves the passing normal replay, including both builds and
all eleven controls. Initial `make doctor verify` and `make -j2 reproduce`
passed; verbose logs are in ignored `work/worker46-round7-*.log`. Final
verification is recorded in `verification.log`. Initial builds emitted two
unnecessary-unsafe warnings; their blocks were removed and the final builds
and full focused replay reran cleanly. Full-suite/catalogue checks remain
coordinator-owned as assigned.

No handler logic, external-subtree closure, actual linked placement, runtime
initialization, concurrency semantics, original full dependency graph,
whole-section identity or whole-ELF identity is claimed. The placement map
is an explicit comparison assumption. The 101 links improve a bounded
source-data proof; they do not close RR04 or change any acceptance gate.
Next: prove the remaining external subtree name/child relocations, then
replace this comparison's declared external placement with an integrated
link whose data objects and consumer functions agree together.

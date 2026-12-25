# RE-009 #3910 · RPC index construction and release in one Rust link

The complete **326-byte constructor at 0x5b57a00 passes all 13 immediate
reference checks** in one safe Rust program. Both router calls now match.
The 11 previously accepted field records are identical to
[writer-reference](../RE-009-i3910-writer-reference/records.json), including
all four calls in the cleanup paths. The [selected record](records.json)
contains nine code, three symbol and one data reference.

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout `ff4f64cdc1ce52546e824625647824f2a264e3a4` with concurrent Storage inputs.
Static non-UI comparison. Neither the node nor any of the compiled probes
ran. This revisits one registered caller and adds no window or gate credit.

## Observed calls

The selector travels in ESI and the hub pointer in RDX. Each call receives
a separate stack result slot in RDI. The compiled and target instructions
agree on both arguments and the 248-byte spacing. The selector names come
from the [production DbKind](../../../src/node115-db/src/db_hub.rs) and
[typed index](../RE-009-node115-db-router-callers/index.rs).

| Operand | Result slot | Selector | Node callee | Length before / after / node |
|---|---|---|---|---:|
| +0x27 | rsp+0xb0 | 21 · EvmTxs | 0x57c58d0 | 1,053 / 1,056 / 1,056 |
| +0x3c | rsp+0x1a8 | 22 · EvmBlockNumbers | 0x57c6110 | 1,053 / 1,056 / 1,056 |

Each of those routers has three direct branch relocations. [Child checks](children.json)
agree at +0x3e3 on a 50-byte release at 0x57d79d0, at +0x40e on the
849-byte tree release at 0x524a160 and at +0x416 on the imported
`_Unwind_Resume`. Code comparisons mask the child function's own
four-byte relocations. The two new checks concern immediate callees.

## Construction order

[construct.py](construct.py) starts from the existing stream projection.
The old table, writer, pending declaration order gives correct automatic
cleanup. Its single struct expression placed the two 32-byte transfers
in a different order near router +0x29f. Declaring the pending tree and
table as locals, then returning `Route { table, writer: if …, pending }`
reproduces the needed transfers with the writer expression in place.
The field declaration, conditional evaluation order, writer type, table
handle, three-variant journal, tree types and `db/src/db_hub.rs:51:18`
source location are preserved. No source bytes or code templates from
the target enter the build. This is a compiler context witness. The
original source spelling and exact key and value types remain unknown.

| Replayed source context | Constructor | Routers | Cleanup | Accepted fields |
|---|---:|---:|---:|---:|
| Two locals, writer in the return expression | 326 | 1,056 | 153 | 13 / 13 |
| Original stream | 326 | 1,053 | 153 | 11 / 13 |
| Pending field declared first | 326 | 1,056 | 147 | 9 / 13 |

The [controls](controls.json) retain both rejected complete records.
Exploration also found that separating all three locals grew each router
to 1,062 bytes. A staged field conversion grew the constructor to 496.
A layout conversion in a separate scratch trial yielded 354 bytes and
was discarded. The selected source and both replayed controls retain
`#![forbid(unsafe_code)]`.

## What the comparison establishes

[link.py](link.py) verifies all 13 actual bindings in the same PIE. It reads
the symbol table, load segments, PLT and dynamic relocations, compares all
nine linked code references outside compiler fields, and checks both
`memcpy` imports, the unwind import and the directory literal. The two
calls enter **one** specialization of the generic router in each build.
The node contains two copies. The two [prior router records](../RE-009-i3910-router-reference/review.json)
have identical code outside 37 relocation fields and name the same 37
destinations. The operand observed in the node establishes which copy the
node actually uses.

In a separate [withholding test](comparison.json) the inherited
[blind comparison](../RE-009-i3910-writer-reference/blind.py) hides all 115
operands of the original seven callers. Two independent fills of the
compiler search index give identical [candidate sets](compiler.json).
The displacement reader sees no text from the seven callers. Eight of
13 assignments are unique and five remain ambiguous. Each new call
admits 0x3d4c7c0, 0x57c58d0 and 0x57c6110 under the existing rule.
The directory literal and the two 48-byte-entry releases also have
duplicate candidates. The object agrees raw in 280 of 326 positions
and at 306 positions after singleton placement. This does not establish
unique placement of the five ambiguous fields.

The unchanged `refs.windows`, `refs.judge` and `verify.check` determine
immediate reference equality. Of the 35 direct nested edges across the
eight code improvements since the 97-row audit, 15 match outside their
fields, nine match imports, and 11 still differ in length. Those 11
belong to already accepted open, hourly and release calls. They include
eight writer calls with 282 bytes against 360. These diagnostics exclude
indirect branches. Full transitive linkage and whole-ELF identity remain
open.

## Source replay after integration

The [three changed pins](prior-pins.tsv) cover the watched client paths
in `production.rs`, the command runner in `publish.rs` and the restore
wrapper in `restore.rs`. Each prior hash agrees with the original
checkout and each replacement agrees with
`86493149fb170fc178b3f1a73e99608c458b777a`.
Replacing just these three entries in the [391 current inputs](inputs.sha256)
recovers the original input list with SHA-256
`d720a49b2b75c1cc6b0732364baf4a2a049203b6b0cc4588f5d3494b6e41e151`.

The [fresh release and object replay](current-release.log) used the same
locked profile and rebuilt all three variants. The selected PIE moved
its index to `0x65600`. The constructor, candidate sets, two rejected
variants, nested calls and withholding comparison still reproduce all
five saved JSON files. The new PIE binds all 13 operands. The five
ambiguous placements and 11 nested length differences remain open.
The original two build logs below retain their earlier hashes.

## Offline replay

The [first](fresh.log) and [second](repeat.log) fresh Linux builds used
rustc 1.95.0 with checked overflow and ThinLTO, one low-priority job,
distinct Cargo targets and the same offline package cache. PIE hashes
and addresses differ. Both yield the same stored caller records,
compiler candidates and nested diagnostics. The [record check](static.log)
also rejects nine corruptions, including switching the two destinations.
The selected source hash is recorded in each build log.

Run from the repository root with the pinned node, Python with Capstone,
NumPy and pyelftools, and the repository's usual static check dependencies.
The compiler pass additionally requires the locked offline Cargo inputs,
GNU binutils and Rust 1.95.0 on Linux x86-64.

```sh
p=research/work-items/RE-009-i3910-construct-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" --self-test
out=work/construct-followup-fresh
nice -n 17 bash "$p/build.sh" "$out"
python3 -B "$p/replay.py" --objects "$out" --sources --self-test
```

The record-only pass rechecks caller bytes, destinations, child comparisons,
source selectors and recorded classes. Rebuilding regenerates the callee
search, the two hidden-operand trials and the linked PIE checks.

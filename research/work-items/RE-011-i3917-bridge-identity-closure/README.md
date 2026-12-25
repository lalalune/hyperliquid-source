# RE-011 #3917: the identity bar of bridge, measured point by point

- Component: `bridge`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- **Four of the seven points are not met.** This packet does not claim the identity gate and changes no gate, owner or registry row.

## Question

Which points of the identity bar do the counted bridge functions meet on main, and what is known only by reading #115?

The functions are those that [the list decided from the binary](../RE-011-i3917-bridge-binary-inventory/README.md) counts after the owner moves of
bc4b651261: 424, 547,440 bytes. Of these, 406 are decided as bridge. The other 18 are undecided there and stay counted because main registers them under
bridge.

**This list is provisional.** A second check of the owner moves found that the ownership rule is not applied evenly between the components. Its repair can
add or remove functions, so the function list is not complete and every total here can change.

## Result

[closure.py](closure.py) measures all points from #115, the registry and the unwind ledgers.

| Point | Result | Measured |
| --- | --- | --- |
| 1. Extents | met | all 424 have one registered window with the extent of their unwind entry; no overlap |
| 2. Raw-equal | **not met** | all 424 registered bodies equal #115 in every byte. **5 of them come from an edited library source, one other from a serde_json release that #115 contradicts.** So 418 count without a reservation |
| 3. Relocation operands | met | all 8,923 operands that leave their function have a recorded relocation, on an operand that can hold it |
| 4. Code destinations | **not met** | 1,201 functions and 3 named imports; 0x3968880 and 0x396d0a0 have no window |
| 5. Data destinations | **not met** | 774 addresses, all in a registered data window whose bytes equal #115, as is everything reached through pointers in that data. For 15 panic Locations of the project's own source the line and column were read from #115 |
| 6. Unwind | **not met** | 412 of 424 have a verdict "equal" for the record, CIE, personality and exception table of #115. For 7 the ledger did not compare the personality routine and the types; 5 are equal but for the padding bytes at the end of the record |
| 7. Limits | stated | below |

[functions.tsv](functions.tsv) and [destinations.tsv](destinations.tsv) have one row per function and per destination.
[measure.json](measure.json) has every list that is shortened here.

## Open points

| Address | What is missing | Next step |
| --- | --- | --- |
| 0x3968880 (897 bytes), 0x396d0a0 (1,035 bytes) | callees of 0x3a346d0 and 0x3a8a1f0 without a window: `ContentDeserializer::deserialize_seq` for the set of profiles. The harness of [reader-types](../RE-011-i3917-bridge-reader-types/README.md) gives 898/1,020 or 884/1,045 bytes, depending on the units: #115 passes the `String` to `try_from` straight from the result slot, the builds copy it first | another form of the conversion of a profile |
| 0x155ca60, 0x368a570, 0x44d6680, 0x44d69f0, 0x44d7210 | the compiled record has four more `DW_CFA_nop` bytes at its end; [the sweep](../RE-002-i11364-unwind-sweep-bridge-storage/README.md) found everything else equal. The compiler pads the last record of an object to 8 bytes and the others to 4 | the same builds with another function after this one |
| 0x3675e90, 0x3676390, 0x3cecbf0, 0x3f0e670, 0x44d7f10, 0x44d83f0, 0x4526e40 | [unwind-objects](../RE-011-i3917-bridge-unwind-objects/README.md) compared the CIE, the call frame program, the call sites and the action bytes, but not which personality routine and types they name | the same builds, with every relocation of the record followed |
| 0x413b390, 0x420ccf0, 0x5305ca0, 0x53067a0, 0x5afe9a0 | bodies from an edited library, see below | the same bytes from unedited rmp-serde |
| 0x5afebd0 | body from serde_json 1.0.154, see below | an equal body with 1.0.152 |
| 15 first-party panic Locations | see below | a source whose statements stand there without having been placed |

For the other rows nothing here shows that a build would fail, or that it would succeed.

## What "met" does not say

**Most destinations were read and not rebuilt.** The owner decided on 2026-12-17 that a relocation field may be filled with the destination read from
#115. So "raw-equal" says that the code is right, not that the destination was found independently. How the 8,923 destinations were obtained:

| Support | Operands |
| --- | ---: |
| predicted without reading the field | 320 |
| read from #115; a compiled object has an equal object there | 645 |
| read from #115; the content of the compiled operand is equal | 868 |
| read from #115; an equal constant, constant of another release, table, peer or body supports it | 747 |
| **read from #115, nothing else than the operand's type supports it** | **5,219** |
| placed by an older packet, not classified here | 1,124 |

Many of the 1,124 were also placed at the destination seen in #115. `operands_placed_by_older_packets` in measure.json counts them per packet.

**A wrong source can hide behind a read field.** These checks look for one:

- *Names.* 800 operands to functions have a recorded compiled name, 234 names in all; 215 lead to one body each. The other 19 are generic names without
  their type arguments, writers, or stand-in helpers of a harness. `NAMES_OF_SEVERAL` in closure.py lists them.
- *Contents.* The [content audit](../RE-001-node115-operand-content-audit/README.md) compared data operands of these functions: 1,697 equal and 51 with another
  path or line in a panic Location. **For 726 no compiled content is recorded.** These counts are
  the audit's, on its commit, and include operands that other rows above already support.
- *Reused bodies.* When that audit was made, 72 rows used a body compiled for another function. For 44 a text, a constant or a specific callee agrees.
  For 28 it does not, or only in part: 17 have only differing callees, 5 a differing callee next to an agreeing one, 1 (0x24b7480) has only its shape, and
  in 5 a text or data differs. **Whether each of these is the right instance is not shown.** Of the 5, 0x2920cd0, 0x2921010 and 0x44d4580 have got
  other rows since; 0x25d5dd0 and 0x4469d20 are not settled. The list is in measure.json.
- *Jump tables.* The 181 tables must fill their data window from its start, be as long as the bounds check says and hold only addresses of instructions.
  For 14 no bounds check confirms the length of the table or of the one before it, so a small shift there could go unseen.

**Panic Locations.** 15 Locations with a path of the project's own source (18 operands). [Own locations](../RE-011-i3917-bridge-own-locations/README.md) compiled the
matched functions with each statement at the line and column that #115 has: the code stays equal and the operand leads to a Location with that content. **The
positions themselves were read from #115, so they are not independent findings**, and point 5 keeps all 15 open. `panic_locations_first_party` lists them. The other
Locations are in library code; they were not checked one by one against the library source here.

**Contradicted releases.** The 59 Locations of serde_json in #115 fit releases 1.0.151 and 1.0.152 and no other published one. [releases.tsv](releases.tsv) has the
release in the lock file behind the older body of each of the 42 counted functions that use such a Location; 35 of those were built with 1.0.154 or 1.0.140, where the
same statement stands on another line. [json-release](../RE-011-i3917-bridge-json-release/README.md) has compiled 34 of them again with 1.0.152 and equal code. **Only 0x5afebd0
still comes from 1.0.154**; the Location it points to was read from #115.

A function without a Location in serde_json is not in this list, whatever its lock file says. Some lock files also name chrono 0.4.45, indexmap 2.7.1, 2.14.2
or 2.15.0, or anyhow 1.0.105, while the Locations in #115 fit chrono 0.4.38, indexmap 2.10.0 and anyhow 1.0.86. This packet did not check whether a counted
function uses code of those crates.

**Edited library sources and compiler settings.** 54 functions use a body from a build that needs more than release with overflow checks and published
libraries. [builds.tsv](builds.tsv) names the packet, the edit or flag and where it stands; the `setting` column of functions.tsv has it per function.

| Edited library source: open | Functions |
| --- | --- |
| rmp 0.8.15 and rmp-serde 1.3.0, `#[inline(never)]` on their writers | 0x420ccf0 |
| rmp-serde 1.3.0, `#[inline(always)]` on `UnknownLengthCompound::from` | 0x413b390 0x5305ca0 0x53067a0 |
| rmp-serde 1.3.0, `#[inline(never)]` on `serialize_newtype_struct` | 0x5afe9a0 |

18 others came from such edits before and have now a build with the published libraries: twelve in [plain writers](../RE-011-i3917-bridge-plain-writers/README.md) and six in
[plain serde_json](../RE-011-i3917-bridge-plain-serde-json/README.md), two of these with a flag.

| Flag on published sources | Functions |
| --- | ---: |
| `-import-instr-limit` 38, 40, 60, 70 or 71 | 24 |
| `-inline-threshold=225 -import-instr-limit=72` | 17 |
| `-inlinehint-threshold=500` | 4 |
| `-import-instr-evolution-factor=0.45` | 2 |
| `-no-stack-coloring` | 2 |

The edits and limits stand in for the import and inlining decisions of the whole node and were chosen until the code agreed. builds.tsv is a list kept by hand. It was
compared with a search for these flags and for edits with `inline` in the scripts of the packets in the `origin` column; the first version of this packet had
missed 0x3688520. Not covered: marks inside a harness, such as `#[inline(never)]` on its own functions, other kinds of edits, and whether the library copies in
this repository equal their published release.

**Data that is right only in its bytes.** The probe behind 0x64f0108 (address cache) and 0x64f01c0 (build mode) has stand-in initializers, and that behind
0x648c5f8 and 0x648c610 a stand-in error type ([referenced data](../RE-011-i3917-bridge-referenced-data/README.md)).

**Callees of others.** 415 of the functions reached are equal only outside their own relocation fields. Their packets answer for them. Six operands have a
recorded place and symbol but no relocation type.

**Function list and unwind.** 37 of the counted functions carry a library tag. This packet moves none. The unwind verdicts are
those of the ledgers that `tools/unwind_registry.py` imports and of unwind-rest. Where these two packets of bridge compared a record without a personality routine
and without an exception table, nothing was left out and the verdict counts in full. Global order in
`.eh_frame_hdr` and one link of the whole node are not covered. Equal code does not show names; many harness types are stand-ins.

## Counters

research/progress.json has the three counts of the binary list: 424 raw-equal, 0 equal only outside their fields, 424 in all. The first counts bytes only and
includes the 5 bodies from edited libraries and the one from a contradicted release.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-identity-closure
python3 -B $P/closure.py --check       # measures again; fails if a point got worse
python3 -B $P/closure.py --self-test   # one defect per control, each must be reported at its point
python3 -m unittest tests.test_bridge_identity_closure_115
```

It needs capstone and numpy. [offline.log](offline.log) has the output.

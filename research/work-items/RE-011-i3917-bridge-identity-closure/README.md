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
| 2. Raw-equal | **not met** | 418 registered bodies equal #115 in every byte. **23 of them come from an edited library source, 35 others from a serde_json release that #115 contradicts.** So 360 count without a reservation. 6 are equal only outside their relocation fields |
| 3. Relocation operands | met | all 8,923 operands that leave their function have a recorded relocation, on an operand that can hold it |
| 4. Code destinations | **not met** | 1,201 functions and 3 named imports; 0x3968880 and 0x396d0a0 have no window |
| 5. Data destinations | **not met** | 774 addresses, 772 in a registered data window whose bytes equal #115. The texts at 0x450630 and 0x93eb06 have none, nor have three texts reached through pointers in that data; 15 panic Locations of the project's own source are known only from probes |
| 6. Unwind | **not met** | 403 of 424 have a verdict "equal" for the record, CIE, personality and exception table of #115. For 15 the ledger did not compare the personality routine and the types; 6 are equal but for the padding bytes at the end of the record |
| 7. Limits | stated | below |

[functions.tsv](functions.tsv) and [destinations.tsv](destinations.tsv) have one row per function and per destination.
[measure.json](measure.json) has every list that is shortened here.

## Open points

| Address | What is missing | Next step |
| --- | --- | --- |
| 0x208da10, 0x20d0090, 0x3a346d0, 0x3a8a1f0, 0x571d250 | two operands each reach the text `struct BridgeValidatorSet with 2 elements`; the compiled type is `ValidatorSet`, and the profiles in it are a derived struct | take them from the harness of [deployments](../RE-002-node115-deps-wave-deployments/README.md), whose set has the right name and profiles read by `TryFrom<String>` |
| 0x47daad0 | three operands reach the text and table of `UserAndNonce`; the compiled type is `BuilderShare` | compile with the right type name |
| 0x3968880 (897 bytes), 0x396d0a0 (1,035 bytes) | callees of 0x3a346d0 and 0x3a8a1f0 without a window: `ContentDeserializer::deserialize_seq` for the set of profiles. Both call the conversion 0x3b2c7e0 through its GOT slot for each element | the same harness; its scope did not contain these two, only their siblings 0x1feaa10, 0x1fe9080 and 0x5694860 |
| 0x450630 | the text `enum UsdcRouting`, used by 0x292d8d0, 0x44dc6d0 and 0x5b09090 | compile the derived `expecting` |
| 0x93eb06 | the text `destination`, used by 0x5afe850 and 0x5afebd0 | register it from the build of its packet |
| 0x43e33a, 0x43e34c, 0x44d4c1 | the path texts `l1/src/bridge2.rs`, `l1/src/bridge_request.rs` and `base/src/cid.rs`, reached through the pointers of ten first-party Locations | they come with the Locations below |
| 0x155ca60, 0x368a570, 0x3b2c7e0, 0x44d6680, 0x44d69f0, 0x44d7210 | the compiled record has four more `DW_CFA_nop` bytes at its end; [the sweep](../RE-002-i11364-unwind-sweep-bridge-storage/README.md) found everything else equal. The compiler pads the last record of an object to 8 bytes and the others to 4 | the same builds with another function after this one |
| 0x14b0e20, 0x1e75780, 0x2f84690, 0x30f5f90, 0x3675e90, 0x3676390, 0x36898b0, 0x3689fd0, 0x3b5eaf0, 0x3cecbf0, 0x3f0e670, 0x44d7f10, 0x44d83f0, 0x4526230, 0x4526e40 | [unwind-objects](../RE-011-i3917-bridge-unwind-objects/README.md) compared the CIE, the call frame program, the call sites and the action bytes, but not which personality routine and types they name | the same builds, with every relocation of the record followed |
| 23 bodies from an edited library | see below | the same bytes from unedited rmp, rmp-serde and serde_json |
| 35 bodies from serde_json 1.0.140 or 1.0.154 | see below | build the same harnesses with 1.0.152 |
| 15 first-party panic Locations | see below | the compiled bridge source must contain the panicking line itself |

Trial builds, compared by relocation target and unwind record; nothing from them is registered:

- *The five readers.* With the right type name all five have equal unwind records, but their set reader compiles to 687 and 777 bytes where #115
  has 897 and 1,035. So **in the registered source of these five the element type of the set is wrong**, not only a name; their code outside the
  fields is equal all the same.
- *0x47daad0.* With the type name `UserAndNonce` the unwind record is equal and 12 of 14 operands lead to equal contents. One differs only in the path of a
  library Location. The other leads through the vtable at 0x649aa38 to 0x4d9c2f0, a 25-byte `Expected::fmt` whose text #115 takes from 0x7d0f05
  with length 18; the compiled one differs.

For the other rows nothing here shows that a build would fail, or that it would succeed.

## What "met" does not say

**Most destinations were read and not rebuilt.** The owner decided on 2026-12-17 that a relocation field may be filled with the destination read from
#115. So "raw-equal" says that the code is right, not that the destination was found independently. How the 8,923 destinations were obtained:

| Support | Operands |
| --- | ---: |
| predicted without reading the field | 320 |
| read from #115; a compiled object has an equal object there | 648 |
| read from #115; the content of the compiled operand is equal | 680 |
| read from #115; an equal constant, constant of another release, table, peer or body supports it | 744 |
| **read from #115, nothing else than the operand's type supports it** | **5,389** |
| placed by an older packet, not classified here | 1,142 |

Many of the 1,142 were also placed at the destination seen in #115. `operands_placed_by_older_packets` in measure.json counts them per packet.

**A wrong source can hide behind a read field.** These checks look for one:

- *Names.* 800 operands to functions have a recorded compiled name, 234 names in all; 215 lead to one body each. The other 19 are generic names without
  their type arguments, writers, or stand-in helpers of a harness. `NAMES_OF_SEVERAL` in closure.py lists them.
- *Contents.* The [content audit](../RE-001-node115-operand-content-audit/README.md) compared data operands of these functions: 1,496 equal and 18 with another
  path or line in a panic Location. **For 953 no compiled content is recorded.** These counts are
  the audit's, on its commit, and include operands that other rows above already support.
- *Reused bodies.* When that audit was made, 72 rows used a body compiled for another function. For 44 a text, a constant or a specific callee agrees.
  For 28 it does not, or only in part: 17 have only differing callees, 5 a differing callee next to an agreeing one, 1 (0x24b7480) has only its shape, and
  in 5 a text or data differs. **Whether each of these is the right instance is not shown.** Of the 5, 0x2920cd0, 0x2921010 and 0x44d4580 have got
  other rows since; 0x25d5dd0 and 0x4469d20 are not settled. The list is in measure.json.
- *Jump tables.* The 181 tables must fill their data window from its start, be as long as the bounds check says and hold only addresses of instructions.
  For 14 no bounds check confirms the length of the table or of the one before it, so a small shift there could go unseen.

**Panic Locations.** 15 Locations with a path of the project's own source (18 operands) come from probe packets or site packets with the path, line and
column read from #115. No compiled bridge function has emitted them. For 0x2c3edb0 the harness is known to have another path at +902 (#115:
`l1/src/qtys/impl_ntl.rs` 6:1); 0x559e320 is its copy. `panic_locations_first_party` lists all 15, and
point 5 counts them as open. The other Locations are in library code; they were not checked one by one against the library source here.

**Contradicted releases.** The 59 Locations of serde_json in #115 fit releases 1.0.151 and 1.0.152 and no other published one. [releases.tsv](releases.tsv) has the
release in the lock file behind each of the 42 counted functions that use such a Location. 7 fit. **31 bodies were compiled with 1.0.154 and 4 with 1.0.140**: in
those releases the same statement stands on another line (`read.rs` 570:9 in #115, 597:9 in 1.0.154). The line does not show in the code of the function, so
the bytes agree all the same; the Location they point to was read from #115.

| Release | Functions |
| --- | --- |
| 1.0.154 | 0x1e0da40 0x1e75780 0x1ea8d00 0x1ecde20 0x1ee1880 0x1ee94c0 0x1f541b0 0x1f92800 0x2920830 0x29209a0 0x2921010 0x2921360 0x2921d70 0x3f8fb30 0x3ff0460 0x40002b0 0x403bcf0 0x403eab0 0x4053540 0x40b5b20 0x41004d0 0x44d40e0 0x44d4250 0x44d50e0 0x44d5790 0x5afb5a0 0x5afca70 0x5afd280 0x5afda20 0x5afe610 0x5afebd0 |
| 1.0.140 | 0x291ea40 0x291f650 0x44d27a0 0x44d3100 |

A function without a Location in serde_json is not in this list, whatever its lock file says. Some lock files also name chrono 0.4.45, indexmap 2.7.1, 2.14.2
or 2.15.0, or anyhow 1.0.105, while the Locations in #115 fit chrono 0.4.38, indexmap 2.10.0 and anyhow 1.0.86. This packet did not check whether a counted
function uses code of those crates.

**Edited library sources and compiler settings.** 70 functions use a body from a build that needs more than release with overflow checks and published
libraries. [builds.tsv](builds.tsv) names the packet, the edit or flag and where it stands; the `setting` column of functions.tsv has it per function.

| Edited library source: open | Functions |
| --- | --- |
| rmp 0.8.15 and rmp-serde 1.3.0, `#[inline(never)]` on their writers | 0x367d890 0x367e750 0x367ee80 0x367f100 0x3680740 0x36811f0 0x3682ea0 0x3683170 0x420ccf0 0x44d39a0 0x44d6240 0x536a470 0x536b800 |
| serde_json 1.0.152, `#[inline(never)]` on `serialize_key` | 0x2920320 0x2922440 0x44d3d10 0x44d5f70 |
| rmp-serde 1.3.0, `#[inline(always)]` on `UnknownLengthCompound::from` | 0x413b390 0x5305ca0 0x53067a0 |
| rmp-serde 1.3.0, `#[inline(never)]` on `serialize_newtype_struct` | 0x5afce10 0x5afe850 0x5afe9a0 |

| Flag on published sources | Functions |
| --- | ---: |
| `-import-instr-limit` 38, 40, 60, 70 or 71 | 24 |
| `-inline-threshold=225 -import-instr-limit=72` | 17 |
| `-inlinehint-threshold=500` | 4 |
| `-no-stack-coloring` | 2 |

The edits and limits stand in for the import and inlining decisions of the whole node and were chosen until the code agreed. builds.tsv is a list kept by hand. It was
compared with a search for these flags and for edits with `inline` in the scripts of the packets in the `origin` column; the first version of this packet had
missed 0x3688520. Not covered: marks inside a harness, such as `#[inline(never)]` on its own functions, other kinds of edits, and whether the library copies in
this repository equal their published release.

**Data that is right only in its bytes.** The probe behind 0x64f0108 (address cache) and 0x64f01c0 (build mode) has stand-in initializers, and that behind
0x648c5f8 and 0x648c610 a stand-in error type ([referenced data](../RE-011-i3917-bridge-referenced-data/README.md)).

**Callees of others.** 522 of the functions reached are equal only outside their own relocation fields. Their packets answer for them. Six operands have a
recorded place and symbol but no relocation type.

**Function list and unwind.** 37 of the counted functions carry a library tag. This packet moves none. The unwind verdicts are
those of the ledgers that `tools/unwind_registry.py` imports and of unwind-rest. Where these two packets of bridge compared a record without a personality routine
and without an exception table, nothing was left out and the verdict counts in full. Global order in
`.eh_frame_hdr` and one link of the whole node are not covered. Equal code does not show names; many harness types are stand-ins.

## Counters

research/progress.json gets the three counts of the binary list: 418 raw-equal, 6 equal only outside their fields, 424 in all. The first counts bytes only and
includes the 23 bodies from edited libraries and the 35 from a contradicted release.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-identity-closure
python3 -B $P/closure.py --check       # measures again; fails if a point got worse
python3 -B $P/closure.py --self-test   # one defect per control, each must be reported at its point
python3 -m unittest tests.test_bridge_identity_closure_115
```

It needs capstone and numpy. [offline.log](offline.log) has the output.

# RE-001-node115-operand-content-audit: do the compiled objects hold what the node holds?

- Components: `transport` (#3911), `action-wire` (#3912), `fees` (#3913), `bridge` (#3917). Part of each; no issue is finished by this.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed.

## Question

A registered window can be raw-equal although its source is wrong: relocation fields are filled with the destination read from #115
(owner decision, 2026-12-17), so the bytes say nothing about what the compiled operand pointed to. The
[independent fees review](../RE-004-node115-fees-independent-review/README.md) found nine windows whose harness text was a run of x.

For every registered first-party function of the four components, and for every operand that reaches `.rodata`, `.data.rel.ro`, `.data`
or `.bss`: does the compiled object behind the row hold the same content, in the same length, as #115 holds at the address the operand
reaches? And for rows that carry the compiled body of another window: does anything besides the shape say it is the same function?

## Result

7,024 windows, 75,755 data operands, registry of commit eccb97d698. Fields per component and class:

| Class: fields (windows) | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| equal | 957 (167) | 1,749 (176) | 3,066 (348) | 54,878 (4,637) |
| differs | 13 (6) | 4 (2) | 34 (9) | 349 (190) |
| never compiled | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| not recorded in the evidence | 0 (0) | 663 (134) | 662 (151) | 9,146 (1,125) |
| only a path or line difference | 301 (53) | 58 (23) | 416 (82) | 3,459 (1,156) |
| all fields | 1,271 | 2,474 | 4,178 | 67,832 |

The first run (commit 40f9ee9d03) left 16,655 fields without recorded content. Since then 27 more builds of the packets that the rows cite were compiled and
their operands followed; each is in [builds.tsv](builds.tsv).
10,471 fields are open now, of the windows that are registered now.

Owner moves (commit bc4b651261 and others) brought 1,182 windows into the four components that the first runs did not have. They hold 4,392 of the open
fields; 6,079 are in the windows that were audited before. Fields of the windows that joined:

| Class: fields of windows that joined | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| equal | 4 | 491 | 1,086 | 20,756 |
| differs | 0 | 0 | 0 | 74 |
| never compiled | 0 | 0 | 0 | 0 |
| not recorded in the evidence | 0 | 46 | 239 | 4,107 |
| only a path or line difference | 4 | 33 | 162 | 1,028 |

Classes, as asked for: *equal*; *differs*; *never compiled* (a placeholder that only has the right length); *not recorded in the
evidence* (no packet kept the compiled content and no captured build shows it: **open, not a pass**); *only a path or line difference*
(both sides are a panic `Location` or a source path, with another path, line or column). Every field is in `findings.tsv.xz`; those that
are neither equal nor open are in [notable.tsv](notable.tsv).

"Equal" rests on four kinds of evidence, named per field in the column `basis`:

| Basis of "equal" | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| rebuilt | 509 | 356 | 1,399 | 36,103 |
| record | 445 | 922 | 1,339 | 11,797 |
| rebuilt elsewhere | 3 | 425 | 308 | 6,287 |
| placed | 0 | 46 | 20 | 691 |
| of `record`: only the verdict kept | 0 | 54 | 254 | 38 |

- `rebuilt`: a build of a packet the row cites was compiled again and its operand followed in the object ([builds.tsv](builds.tsv)).
- `record`: a packet the row cites had written the compiled content down. Where it kept only the verdict, the note says "as the packet states".
  For transport most of it comes from [operand-content](../RE-006-node115-transport-4of4-dec24-operand-content/README.md), which rebuilt 33 harnesses for this.
- `rebuilt elsewhere`: a build of another packet has the same body and the same content. Such a build can only confirm, never refute.
- `placed`: a data packet rebuilt a harness and kept the object that this field reaches. Those packets keep equal objects only, so they
  can only confirm too.

### Never compiled: none left, 310 windows were repaired here

- 307 `Visitor::expecting` windows of 25 bytes rested on `RE-001-node115-first-party-debug-wave1-census/main.rs`, which has one function per
  length with the text `xxxxxxxxx...`. That included the nine fees windows of the review.
- Three `rmp_serde` field serializers rested on `RE-009-i3923-abci-rmp-serde-wave12` with keys such as `opt_len_12_a`; #115 has
  `total_fees_collected` (0x3d33bc0), `total_spot_fees_collected` (0x3d34830) and `expiresAfter` (0x59d83a0).

[expecting.rs](expecting.rs) and [names](names) compile the real texts; [repair.py](repair.py) requires that code, length and text equal #115
before it places the operand. The new rows keep the old row, unchanged, as `prior_candidate`. 309 of the 310 are raw-equal; in
0x59d83a0 the text operand is now placed and four call fields stay open. The two call fields of 0x3d33bc0 and of 0x3d34830 are the values that
[RE-004-i3913-fees-relocations-final](../RE-004-i3913-fees-relocations-final/README.md) had read from #115; they say nothing about the callee. Of the 310 destinations, 30 are the only copy of the text in
`.rodata`, 179 were derived without the operand by [RE-007](../RE-007-alt-visitor-description-witness/README.md), and 101 were **read from
the operand in #115**: there the text has several copies, and which copy is meant is not proved by the compiled object.
`repair.py --apply` also adds this packet to the later packets that two older `rebuild.py` scripts peel off a row before they recompute
(RE-001-i3925-vaults-relocations and RE-001-i3917-bridge-relocations-raw-equal), and renews the digest of each script in its manifest.
The type names come from the labels of the rows, which earlier packets had read from the node; all 310 agree with the text in #115.
The table counts these rows by their repaired source, so the class is empty now.

### Differs: 400 fields

| Packet of the source | component | fields | windows |
| --- | ---: | ---: | ---: |
| RE-002-node115-deps-wave-operations | action-wire | 254 | 139 |
| RE-002-node115-deps-wave-requests | action-wire | 78 | 42 |
| RE-004-node115-volume-folds | fees | 16 | 4 |
| RE-004-node115-open-order-cap | fees | 14 | 4 |
| RE-010-alt-action-serializers | action-wire | 12 | 6 |
| RE-012-node115-lz4-timing | transport | 8 | 1 |
| RE-010-alt-action-deserializers | action-wire | 5 | 3 |
| RE-010-alt-action-serializers | bridge | 4 | 2 |
| RE-001-node115-first-party-debug-wave1-census | fees | 4 | 1 |
| RE-012-node115-frame-read | transport | 2 | 2 |
| RE-012-node115-registry-keys | transport | 2 | 2 |
| RE-012-node115-rw-observers | transport | 1 | 1 |

- **Names in the Serde content packets (action-wire)**: the harnesses of RE-002-node115-deps-wave-operations and -requests (and the others in the table with
  texts) declare enums and variants under other names than #115, mostly shortened ones. The code is equal, the error texts are not. [names.tsv](names.tsv) lists every
  compiled text beside the one #115 has at the same operand: 141 pairs. Not repaired here.
- **RE-004-node115-volume-folds and -open-order-cap (fees)**: the thread-local or static initial value names a `Default` function of `PerpVolume` and `SpotVolume` with another body
  than 0x44e9f40 and 0x3d25c00, so the field types of the two structs are not those of #115.
- Gone: 0x2871710, 0x4686df0, 0x534f7a0 +1258 (action-wire). The first run found that `SetUsdcEvmContract` in `RE-008-alt-global-votes` had its variant names in another order than #115
  (d, b, l, L, i, o). Commit 461a953945 corrected the source; built again, all three name lists are l, L, i, d, b, o as in #115.
- Two fields of the first run are gone because [last-six-rows](../RE-012-i3911-transport-last-six-rows/README.md) gave the rows the right source: 0x50df4c0 +51 (the closure with
  `savep` in place of `serde_json::from_str: `) and 0x4784130 +468 (a format template with its pieces in another order).
  Their class with the new source: 0x4784130 equal.
- **0x36ccc20, four fields (fees)**: Debug vtables of placeholder types (`Opaque8A`), not of the real field types.
- **13 fields in six transport windows** (0x2b788e0, 0x47721f0, 0x4781450, 0x47855c0, 0x4785a10, 0x5ab4390) reach a vtable or static whose *function* has another body than
  the one the harness compiled. The object has the same shape. `statics.tsv` of [the identity closure](../RE-012-i3911-transport-identity-closure/statics.tsv)
  names for each a packet that compiles the function of #115; no single build has both, so the fields stay in this class.
- The first run also had seven fields that name the build-mode cell 0x64f01c0 (0x26fe940, 0x26ff210, 0x2700010, 0x27005e0 and three in 0x477dea0). The cell compiled by
  [its own packet](../RE-006-node115-transport-4of4-dec24-build-mode-initializer/README.md) equals #115; they count as equal with that packet as their basis.

### Only another path, line or column: 4,234 fields at 194 addresses

A data window on main reproduces the 24 bytes of each of these Locations, but most of those windows are probes that call `Location::caller()` at a path, line and column
read from #115. That says nothing about the source. [locations.py](locations.py) therefore asks what stands at the place; [locations.tsv](locations.tsv) has one
row per address with the text of the source line:

| State | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| the harness compiled this library source: same file, line and column | 76 | 36 | 316 | 3,057 |
| the unmodified library source has the panic there | 9 | 20 | 67 | 400 |
| a matched function gives it, laid out at the line and column of #115 (RE-006-node115-transport-4of4-dec24-source-positions) | 117 | 0 | 0 | 0 |
| probe only: open | 74 | 2 | 33 | 2 |
| compiled from bincode 2.0.1 with one line split to reach line 171: open | 25 | 0 | 0 | 0 |

- *The harness compiled this library source*: `rmp-serde` 1.3.0, `serde_core` 1.0.229 and `tokio` 1.53.1. File, line and column agree; only the folder of the vendored
  copy differs. Settled.
- *The unmodified library source has the panic there*: the harness used another release (`serde_json` 1.0.140 and others), and `serde_json` 1.0.152,
  `indexmap` 2.10.0, `lz4_flex` 0.11.6 or `primitive-types` 0.12.2 in this repository have the panicking operation at the line and column of #115. The Location is explained; the row still cites a build
  with the other release.
- *A matched function gives it*: [source-positions](../RE-006-node115-transport-4of4-dec24-source-positions/README.md) lays the text of functions that match #115 out at the line and
  column of #115, and the compiler emits the same Location. That shows which operation panics; the line number itself was read from #115. The packet reaches
  95 of the 115 operands it asks about; 20 operands of two of its objects are in functions it does not build.
- *Open*: the other first-party places (`base/src`, `l1/src`, `net_utils/src`), and `bincode-fork`.
  Most fees fields here are the overflow Locations of `l1/src/qtys` and `scaled_vlm.rs`, which the harnesses do not have.

### Bodies used for more than one window: 1,379 rows

`reuse.py` compares #115 with #115: the window against the window whose compiled body it carries. A callee that more than ten source
windows share (formatting, allocation) is not counted as a witness, because it also agrees in the four known wrong transport copies.

| Rows | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| a text or constant agrees | 5 | 26 | 51 | 785 |
| some texts agree, some differ | 0 | 1 | 2 | 5 |
| the row's own compiled content agrees | 0 | 0 | 2 | 2 |
| a specific callee agrees | 17 | 18 | 8 | 164 |
| a specific callee agrees, another differs | 1 | 5 | 3 | 35 |
| texts or data differ, none agrees | 0 | 4 | 10 | 10 |
| callees differ, no text or specific callee agrees | 0 | 17 | 4 | 38 |
| only general callees agree | 0 | 0 | 2 | 139 |
| no witness: only shape | 1 | 1 | 0 | 23 |

The last four lines have no witness. "Differ, none agrees" means that this window is another instance than the source it carries: the
shape is right, the type or the text is not. Examples: 0x2bb4720 writes two other field names than its source 0x2758990; 0x25d5dd0 prints `BridgeEpoch`,
its source `Unvalidated`. Of the four known wrong transport windows 0x50df4c0, 0x1505980 and 0x17409d0 are in this
group. 0x4773ef0 is now registered with the body of 0x1505980 and shares a callee with it, but 0x1505980 is itself a wrong copy of 0x47739c0:
the table compares one step only, so a row can agree with a source that is wrong. The controls test all four against 0x47739c0 or 0x50dd610.
Addresses and texts are in [reuse.tsv](reuse.tsv). None of these rows is changed here.

## Method

1. `origin.py` walks a row back through `prior_candidate` and the exact-copy records to the packets whose compiled body it carries. A packet that
   gave the row another source ends the walk; `redirect.py` goes on from a collecting packet to the packet that compiled the body.
2. `capture.py` pairs the functions of a build with the windows (whole body equal outside the relocation fields) and follows each
   relocation to its string, constant, jump table, Location, vtable or static, with the pointers inside. If one build has several
   functions with the same body, the one that agrees best counts. That favours "equal".
3. `records.py` reads what packets recorded about their own objects. Values decoded from #115 are not used as compiled content.
4. `node.py` compares with #115 at the address the operand reaches. Lengths: the length of a text passed in code is an immediate and is
   equal because the code is; the length in a slice is a word of the object and is compared; so are Location lengths, lines and columns.
   A function behind a pointer must have the same size and the same bytes outside its own relocation fields.
5. `audit.py --collect` joins them. `evidence.json.xz` keeps the compiled content of every field, so `--check` needs no compiler.
   Home folders in compiled Location paths are stored as `~/`.

## Operands that name a C symbol: "same linked symbol"

A rule for operand counts of every component, agreed on 2026-12-27 by the sessions that hold them. The counts above are not affected: they cover data operands only,
and a symbol without content in the build is open here.

A call from Rust code to a C function that the harness only declares is not "equal by content". It may count as "same linked symbol" if all of this holds:

1. The harness declares the symbol under the exact exported name and with the signature of the pinned crate.
2. The symbol has external linkage and global binding in the object of the pinned crate version. Static functions and compiler variants (`.constprop`, `.isra`, `.part`)
   do not count.
3. The function at the target's address is registered to exactly that symbol and matched over its whole extent with that object. Its own operands are compared, not
   masked and not filled from the target. If another function of the node has the same code outside its fields, the fields must tell the two apart; otherwise the
   operand stays open. Where the node calls through a pointer slot (`call [rip+...]`), or the operand is the slot itself, the relocation of the slot must resolve to
   exactly that function (`0x64df4a0` to `0x635de30` for `_rjem_sdallocx`); the slot address alone proves nothing.
4. The label passes upward: an operand whose callee reaches such a symbol anywhere below it is "same linked symbol" too, never "equal by content". This includes
   callees in core, alloc and std.

Every packet gives two figures: the strict one, and the strict one plus linked symbols. The split is always shown, and no gate cites the second figure as if it were the first.

Limit: the name in a declaration written by hand is our choice. The label shows that the call reaches the function we named, not that the original source called it by
that name. A harness that is rebuilt anyway should link the real crate, which is the better proof.

Known to need a recount: RE-001-node115-vaults-operand-content and RE-001-node115-assets-operand-content, whose "equal by content" includes such symbols below a callee.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-operand-content-audit/audit.py --check    # classes again from content and #115, controls
python3 -B research/work-items/RE-001-node115-operand-content-audit/locations.py --check # the windows cited for the paths and lines
python3 -B research/work-items/RE-001-node115-operand-content-audit/reuse.py            # the reuse table, known wrong copies
python3 -B research/work-items/RE-001-node115-operand-content-audit/repair.py --check   # the 310 bodies, controls
python3 -m unittest tests/test_operand_content_audit_115.py
```

[offline.log](offline.log) is the output of the first four. rustc 1.95.0, `--target x86_64-unknown-linux-gnu`; no extra passes, no unusual flags. The commands of the
newer builds in `builds.tsv` use the scripts in [builds](builds): they run the packet's own build script in a tree of links, without network and without the right to
write into the checkout.
Controls: a changed byte, a run of one letter, an address moved by one, a changed jump table entry, Location line, slice length or
pointed-to text is refused in every equal field it can be applied to; the four known wrong copies are refused.

## Limits

- **10,471 of 75,755 fields are not recorded and stay open.** `counts.json` lists them by packet. The largest are
  RE-002-node115-deps-wave-deployments (1,067),
  RE-008-i3926-global-vote-53b2db0 (566),
  RE-002-node115-deps-wave-requests (549),
  RE-002-node115-deps-wave-content (344),
  RE-008-alt-state-type-decoders (298),
  RE-010-alt-action-serializers (243),
  RE-001-node115-set-bole-content (229),
  RE-005-i3912-eip712-type-builders (190).
- Calls and GOT operands are not part of this audit, and neither are operands inside the window's own code.
- A row's evidence is taken as it was when the registry was read.
- A recorded content is only as good as the packet that wrote it down; it was not compiled again here.
- The placeholder harness of debug wave 1 serves 489 more `expecting` windows in components outside this audit. They have the same defect
  and are not touched here.

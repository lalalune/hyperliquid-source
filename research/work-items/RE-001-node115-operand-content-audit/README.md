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

5,910 windows, 48,232 data operands, registry of commit 91d210c07f. Fields per component and class:

| Class: fields (windows) | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| equal | 584 (97) | 910 (130) | 1,218 (203) | 27,093 (3,115) |
| differs | 20 (11) | 0 (0) | 4 (1) | 3 (3) |
| never compiled | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| not recorded in the evidence | 467 (84) | 1,050 (162) | 1,546 (239) | 13,594 (1,889) |
| only a path or line difference | 205 (31) | 14 (12) | 101 (29) | 1,423 (213) |
| all fields | 1,276 | 1,974 | 2,869 | 42,113 |

The first run (commit 40f9ee9d03) left 16,655 fields without recorded content. No build could be added yet: the machine had no disk space for a compiler.
16,657 fields are open now, of the windows that are registered now.

Classes, as asked for: *equal*; *differs*; *never compiled* (a placeholder that only has the right length); *not recorded in the
evidence* (no packet kept the compiled content and no captured build shows it: **open, not a pass**); *only a path or line difference*
(both sides are a panic `Location` or a source path, with another path, line or column). Every field is in `findings.tsv.xz`; those that
are neither equal nor open are in [notable.tsv](notable.tsv).

"Equal" rests on four kinds of evidence, named per field in the column `basis`:

| Basis of "equal" | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| rebuilt | 513 | 143 | 204 | 5,202 |
| record | 55 | 596 | 939 | 20,402 |
| rebuilt elsewhere | 16 | 84 | 13 | 731 |
| placed | 0 | 87 | 62 | 758 |
| of `record`: only the verdict kept | 0 | 54 | 235 | 38 |

- `rebuilt`: a build of a packet the row cites was compiled again and its operand followed in the object ([builds.tsv](builds.tsv)).
- `record`: a packet the row cites had written the compiled content down. Where it kept only the verdict, the note says "as the packet states".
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

### Differs: 27 fields

- **0x2871710, 0x4686df0, 0x534f7a0 +1258 (action-wire), a real error in the source.** `SetUsdcEvmContract` in
  `RE-008-alt-global-votes/harness/l/src/votes.rs` names its variants d, b, l, L, i, o. #115 lists l, L, i, d, b, o, and Serde writes that
  list in declaration order, so the names sit on the wrong variants. The code is equal because it only uses the index. Not repaired here.
- Two fields of the first run are gone because [last-six-rows](../RE-012-i3911-transport-last-six-rows/README.md) gave the rows the right source: 0x50df4c0 +51 (the closure with
  `savep` in place of `serde_json::from_str: `) and 0x4784130 +468 (a format template with its pieces in another order).
  Their class with the new source: 0x4784130 not recorded in the evidence, 0x50df4c0 not recorded in the evidence.
- **0x36ccc20, four fields (fees)**: Debug vtables of placeholder types (`Opaque8A`), not of the real field types.
- 20 fields in 11 transport windows reach a vtable or static whose *function* has another body than the one compiled
  (`FnOnce::call_once` instances, `Mutex::default`, one closure): in RE-012-node115-frame-read, -registry-keys, -async-greeting, -lz4-timing and -rw-observers,
  RE-012-i3911-transport-limited-decode-wave2 and -rate-buckets-tracker-load-477dea0. The object has the same shape; the function
  behind it is not reproduced.

### Only another path, line or column: 1,743 fields at 109 addresses

For every one of these addresses a data window on main was compiled with the path, line and column of #115, and its 24 bytes equal #115
([locations.tsv](locations.tsv), checked by [locations.py](locations.py)):

| Packet | fields | addresses |
| --- | ---: | ---: |
| [RE-001-node115-foundation-dependency-locations](../RE-001-node115-foundation-dependency-locations/README.md) | 1,503 | 34 |
| [RE-001-node115-foundation-base-src-locations](../RE-001-node115-foundation-base-src-locations/README.md) | 85 | 18 |
| [RE-012-node115-m-transport-b](../RE-012-node115-m-transport-b/README.md) | 56 | 23 |
| [RE-004-node115-m-assets-b](../RE-004-node115-m-assets-b/README.md) | 33 | 8 |
| [RE-002-i3929-elf-json-locations](../RE-002-i3929-elf-json-locations/README.md) | 27 | 11 |
| [RE-006-node115-transport-4of4-dec24-data-wave8](../RE-006-node115-transport-4of4-dec24-data-wave8/README.md) | 11 | 1 |
| [RE-005-i3907-serialization-diagnostic-objects](../RE-005-i3907-serialization-diagnostic-objects/README.md) | 11 | 1 |
| [RE-012-node115-transport-named-data](../RE-012-node115-transport-named-data/README.md) | 6 | 6 |
| [RE-004-i3913-fees-data-objects](../RE-004-i3913-fees-data-objects/README.md) | 4 | 2 |
| [RE-002-i3929-elf-http-stack-locations](../RE-002-i3929-elf-http-stack-locations/README.md) | 4 | 4 |
| [RE-006-i3915-orderbook-foreign-locations](../RE-006-i3915-orderbook-foreign-locations/README.md) | 3 | 1 |

So the constant is reproduced in each case, but by a probe that calls `Location::caller()` at that place, not by the harness of the function. The
harness keeps its own path, or another release of the dependency. That stays a limit of the row: it does not
show that the function's source stands at this line. In 6 fields (`lz4_flex`) the packet kept only the length of the path, not its text.

### Bodies used for more than one window: 1,328 rows

`reuse.py` compares #115 with #115: the window against the window whose compiled body it carries. A callee that more than ten source
windows share (formatting, allocation) is not counted as a witness, because it also agrees in the four known wrong transport copies.

| Rows | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| a text or constant agrees | 5 | 27 | 42 | 729 |
| some texts agree, some differ | 0 | 3 | 2 | 6 |
| the row's own compiled content agrees | 0 | 0 | 2 | 2 |
| a specific callee agrees | 21 | 15 | 8 | 169 |
| a specific callee agrees, another differs | 3 | 5 | 3 | 35 |
| texts or data differ, none agrees | 3 | 3 | 10 | 11 |
| callees differ, no text or specific callee agrees | 0 | 18 | 4 | 38 |
| only general callees agree | 0 | 0 | 2 | 137 |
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

- **16,657 of 48,232 fields are not recorded and stay open.** `counts.json` lists them by packet. The largest are
  RE-002-node115-deps-wave-operations (2,070),
  RE-001-node115-vote-global-rmp-pair (1,120),
  RE-010-alt-action-deserializers (1,113),
  RE-002-node115-serde-family-b (1,011),
  RE-005-i3912-spot-deploy-readers (682),
  RE-002-node115-deps-wave-requests (627),
  RE-002-node115-deps-wave-content (420),
  RE-010-alt-action-serializers (419).
- Calls and GOT operands are not part of this audit, and neither are operands inside the window's own code.
- A row's evidence is taken as it was when the registry was read.
- A recorded content is only as good as the packet that wrote it down; it was not compiled again here.
- The placeholder harness of debug wave 1 serves 489 more `expecting` windows in components outside this audit. They have the same defect
  and are not touched here.

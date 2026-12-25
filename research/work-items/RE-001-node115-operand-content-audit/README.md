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

5,907 windows, 48,228 data operands, registry of commit 8384270ccd. Fields per component and class, before the repair below:

| Class: fields (windows) | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| equal | 584 (97) | 892 (112) | 1,207 (192) | 26,807 (2,832) |
| differs | 22 (13) | 0 (0) | 4 (1) | 3 (3) |
| never compiled | 0 (0) | 18 (18) | 11 (11) | 281 (281) |
| not recorded in the evidence | 464 (82) | 1,050 (162) | 1,546 (239) | 13,595 (1,889) |
| only a path or line difference | 206 (32) | 14 (12) | 101 (29) | 1,423 (213) |
| all fields | 1,276 | 1,974 | 2,869 | 42,109 |

Classes, as asked for: *equal*; *differs*; *never compiled* (a placeholder that only has the right length); *not recorded in the
evidence* (no packet kept the compiled content and no captured build shows it: **open, not a pass**); *only a path or line difference*
(both sides are a panic `Location` or a source path, with another path, line or column). Every field is in `findings.tsv.xz`; those that
are neither equal nor open are in [notable.tsv](notable.tsv).

"Equal" rests on four kinds of evidence, named per field in the column `basis`:

| Basis of "equal" | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| rebuilt | 526 | 125 | 193 | 4,921 |
| record | 55 | 596 | 939 | 20,398 |
| rebuilt elsewhere | 3 | 84 | 13 | 731 |
| placed | 0 | 87 | 62 | 757 |
| of `record`: only the verdict kept | 0 | 54 | 235 | 38 |

- `rebuilt`: a build of a packet the row cites was compiled again and its operand followed in the object ([builds.tsv](builds.tsv)).
- `record`: a packet the row cites had written the compiled content down. Where it kept only the verdict, the note says "as the packet states".
- `rebuilt elsewhere`: a build of another packet has the same body and the same content. Such a build can only confirm, never refute.
- `placed`: a data packet rebuilt a harness and kept the object that this field reaches. Those packets keep equal objects only, so they
  can only confirm too.

### Never compiled: 310 windows, all repaired here

- 307 `Visitor::expecting` windows of 25 bytes rest on `RE-001-node115-first-party-debug-wave1-census/main.rs`, which has one function per
  length with the text `xxxxxxxxx...`. That includes the nine fees windows of the review.
- Three `rmp_serde` field serializers rest on `RE-009-i3923-abci-rmp-serde-wave12` with keys such as `opt_len_12_a`; #115 has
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

### Differs: 29 fields

- **0x2871710, 0x4686df0, 0x534f7a0 +1258 (action-wire), a real error in the source.** `SetUsdcEvmContract` in
  `RE-008-alt-global-votes/harness/l/src/votes.rs` names its variants d, b, l, L, i, o. #115 lists l, L, i, d, b, o, and Serde writes that
  list in declaration order, so the names sit on the wrong variants. The code is equal because it only uses the index. Not repaired here.
- **0x50df4c0 +51 (transport)**: the wrong closure, `serde_json::from_str: ` where #115 has `savep`. Known; the reuse check below finds it too.
- **0x4784130 +468 (transport)**: a format template with its pieces in another order (`{}/file_mod_time_tracker/{}{}.json` against
  `{}{}/file_mod_time_tracker/{}.json`, by position of the arguments).
- **0x36ccc20, four fields (fees)**: Debug vtables of placeholder types (`Opaque8A`), not of the real field types.
- 20 fields in 11 transport windows reach a vtable or static whose *function* has another body than the one compiled
  (`FnOnce::call_once` instances, `Mutex::default`, one closure): in RE-012-node115-frame-read, -registry-keys, -async-greeting, -lz4-timing and -rw-observers,
  RE-012-i3911-transport-limited-decode-wave2 and -rate-buckets-tracker-load-477dea0. The object has the same shape; the function
  behind it is not reproduced.

### Bodies used for more than one window: 1,331 rows

`reuse.py` compares #115 with #115: the window against the window whose compiled body it carries. A callee that more than ten source
windows share (formatting, allocation) is not counted as a witness, because it also agrees in the four known wrong transport copies.

| Rows | transport | bridge | fees | action-wire |
| --- | ---: | ---: | ---: | ---: |
| a text or constant agrees | 5 | 27 | 42 | 730 |
| some texts agree, some differ | 0 | 3 | 2 | 5 |
| the row's own compiled content agrees | 0 | 0 | 2 | 2 |
| a specific callee agrees | 22 | 15 | 8 | 169 |
| a specific callee agrees, another differs | 3 | 5 | 3 | 35 |
| texts or data differ, none agrees | 4 | 3 | 10 | 12 |
| callees differ, no text or specific callee agrees | 0 | 18 | 4 | 38 |
| only general callees agree | 0 | 0 | 2 | 139 |
| no witness: only shape | 1 | 1 | 0 | 21 |

The last four lines have no witness. "Differ, none agrees" means that this window is another instance than the source it carries: the
shape is right, the type or the text is not. Examples: 0x2bb4720 writes two other field names than its source 0x2758990; 0x25d5dd0 prints `BridgeEpoch`,
its source `Unvalidated`. Of the four known wrong transport windows 0x50df4c0, 0x1505980 and 0x17409d0 are in this
group. 0x4773ef0 is now registered with the body of 0x1505980 and shares a callee with it, but 0x1505980 is itself a wrong copy of 0x47739c0:
the table compares one step only, so a row can agree with a source that is wrong. The controls test all four against 0x47739c0 or 0x50dd610.
Addresses and texts are in [reuse.tsv](reuse.tsv). None of these rows is changed here.

## Method

1. `origin.py` walks a row back through `prior_candidate` and the exact-copy records to the packets whose compiled body it carries.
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
python3 -B research/work-items/RE-001-node115-operand-content-audit/reuse.py            # the reuse table, known wrong copies
python3 -B research/work-items/RE-001-node115-operand-content-audit/repair.py --check   # the 310 bodies, controls
python3 -m unittest tests/test_operand_content_audit_115.py
```

[offline.log](offline.log) is the output of the first three. rustc 1.95.0, `--target x86_64-unknown-linux-gnu`; no extra passes, no unusual flags.
Controls: a changed byte, a run of one letter, an address moved by one, a changed jump table entry, Location line, slice length or
pointed-to text is refused in every equal field it can be applied to; the four known wrong copies are refused.

## Limits

- **16,655 of 48,228 fields are not recorded and stay open.** `counts.json` lists them by packet. The largest are
  RE-002-node115-deps-wave-operations (2,070),
  RE-001-node115-vote-global-rmp-pair (1,120),
  RE-010-alt-action-deserializers (1,107),
  RE-002-node115-serde-family-b (1,011),
  RE-005-i3912-spot-deploy-readers (682),
  RE-002-node115-deps-wave-requests (427),
  RE-002-node115-deps-wave-content (420),
  RE-010-alt-action-serializers (414).
- Calls and GOT operands are not part of this audit, and neither are operands inside the window's own code.
- A row's evidence is taken as it was when the registry was read, without the rows this packet adds.
- A recorded content is only as good as the packet that wrote it down; it was not compiled again here.
- The placeholder harness of debug wave 1 serves 489 more `expecting` windows in components outside this audit. They have the same defect
  and are not touched here.

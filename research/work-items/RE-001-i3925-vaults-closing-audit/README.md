# RE-001 #3925 · vaults: closing audit for an independent reviewer

- Component `vaults` (#3925), modelled on the serialization packets of #3907. Target: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
  never run.
- Question: for the 235 functions that the [vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md) assigns to
  vaults, which identity evidence exists and what is missing?
- Result: every function is compared, and so is every piece of data and every unwind record they use. Missing are 5 functions of other
  components that they call, and an independent review. **The identity gate stays false**; this packet changes no window,
  owner or gate.

| Evidence | Done | Missing |
| --- | --- | --- |
| Function list | 235 functions, 355,038 bytes, each one FDE; no function is reached only from vaults ([closure](../RE-001-i3925-vaults-function-inventory/closure.py)) | functions reached only through pointers in data and flagged by no input are not searched for |
| Code | 187 equal in every byte; 48 equal outside relocation fields | 0 |
| Relocation fields | 1,594 masked fields of 48 functions: all on an operand of the right kind, none reaches the middle of a function | 0 unchecked; 41 of the 48 functions [can be filled](../RE-001-i3925-vaults-relocation-placement/README.md), 7 cannot; the registry keeps the masks |
| Direct call targets | 794 of 798 functions have a window | `0x4e386d0` (2,193 bytes) `0x5490660` (2,862) `0x55a03c0` (515) `0x57cbe30` (842) |
| Functions reached through `.got` | 77 of 78 have a window | `0x421b2e0` (331) |
| Imports | `memcpy`, `memcmp`, `bcmp` by name; PLT call `0x63f0a50` | nothing to compare in this binary |
| `.rodata` | 429 of 429 addresses in a data window | 0 |
| `.data.rel.ro` | 169 of 169: 82 panic locations, 44 `&str` records, 43 vtables | 0 |
| Vtable slots | 50 of 50 drop and method slots are functions with a window | 0 |
| `.data` | 6 of 6 addresses (3 `LazyLock` statics) | 0 |
| Unwind | 235 of 235 `equal`: FDE, CIE, personality; 75 exception tables, 8,071 bytes | order and place in the sections |
| Independent review | | open |

The last data windows and unwind records came with this packet:
[reference data](../RE-001-i3925-vaults-reference-data/README.md) and
[unwind closing](../RE-002-i11364-unwind-sweep-vaults-closing/README.md).

## Method

[audit.py](audit.py) decodes each function with capstone, requires the decode to cover the whole FDE, and takes every rel32
branch and every RIP-relative operand. It compares the registered body with #115 outside the masks, checks every masked field, and
joins the destinations with the byte-window registry, the data-window registry and the unwind ledgers
(`tools/unwind_registry.py`, which checks each `equal` record digest against #115).

- [functions.tsv](functions.tsv): state, masked fields, unwind verdict, exception table size
- [fields.tsv](fields.tsv): every masked field with its instruction and destination
- [references.tsv](references.tsv): every distinct destination, a user, its kind and what compares it
- [vtables.tsv](vtables.tsv): size, alignment and slots
- [summary.json](summary.json): the counts above

Without options it repeats this, requires the same facts, and runs ten controls (moved, removed and relabelled mask, short
extent, dropped function, changed destination, vtable or field, lost unwind verdicts, lost data windows). Later registry changes may
add comparisons but not lose one.

## What a reviewer should look at

- *Ownership.* 207 owners follow from the owner ledger, 20 from the registered component, 8 from written decisions. 60 functions
  that once were vaults windows are action-wire now. The inventory gives the rule and reason per row.
- *Names.* Types and functions of the reconstructed sources have inferred names. Panic locations give the file and line in
  9 places.
- *Compared is not named.* A window at a destination shows that the callee was compared, not that the rebuild calls the same thing. In
  most harnesses a callee outside the compared function is a stub.
- *Shared copies.* `0x41ca680` and `0x4515ea0` are copies of a body that is compared at another address.
- *One known mismatch of copies:* the call at `0x5b064c0`+245 reaches `0x5963a10`; the rebuild's symbol belongs to the copy
  at `0x14cac50`.

## Reproduce

```sh
P=research/work-items/RE-001-i3925-vaults-closing-audit
python3 -B $P/audit.py
python3 tools/run_tests.py --only tests/test_vaults_closing_audit_115.py
```

## RE-001 #3925 · Archived destinations after placement

At 48dfe9cedc9 the #115 closing audit stopped with
`control accepted: a field destination changed`. Its control replaces
0x641cf50 at 0x17fdca0+26 with 0x1. The old check compared the live masks
against a subset of fields.tsv. Placement removed this mask, so the
comparison never examined the changed destination.

For each archived field absent from the live mask list, audit.py now decodes
the pinned #115 instruction, checks its operand kind and resolves its target
through the same section and GOT rules as the live fields. The original
1,594 rows, frozen function list and negative control are unchanged. At this
revision 1,591 archived destinations and three live masks were checked.
[Offline rerun](placed.log) rejects all ten changes. This check concerns
the historical 235-function set only. It does not enlarge the identity audit.

## RE-001 #3925 · The mask controls when no window is masked, and what the list covers today

Commit 16ffa4c4ee2 (2026-12-26 19:06) filled the last three fields, those of 0x3dda220. Since then the check passed but the
controls stopped with StopIteration, because they took the first live window with masks. They now take the first function
whose current row, or a row it replaced (`prior_candidate`), still has exactly the archived fields: at this
revision 0x17fdca0, `node115-w20-serde-core-17fdca0`, 9 fields. Its unplaced body is in the repository and its digest is checked.
The unchanged masks must first be accepted and give the archived rows of fields.tsv; then the moved, the removed and the
relabelled mask are refused as before. A StopIteration no longer counts as a refusal, and each control prints its reason
([log](replaced.log)).

The 235 functions are the vaults list of 2026-12-25, **not the current one**. 191 of them (334,021 bytes) are on the
[current list](../RE-001-node115-vaults-binary-inventory/) of 269; 44 have another owner now (21,017 bytes). 78 functions of the
current list (67,062 bytes) are not in this audit; the [identity closure](../RE-001-node115-agy-vaults-identity-closure/) covers all 269.
For the 235, all are raw-equal after placement now, no field is masked, and the 5 callees named missing above have a window
(798 of 798 direct targets, 78 of 78 through `.got`). The table above is the state of 2026-12-25.

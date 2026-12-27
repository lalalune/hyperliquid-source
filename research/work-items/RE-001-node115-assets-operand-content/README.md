# RE-001 #3908 · Operand content of the assets functions

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The file is read as data and never run. Registry of commit `661c58aad0`. Part of #3908. No match and no gate changes here.

Question: what does every data, call and GOT operand of the 791 functions of the [assets list](../RE-001-node115-assets-binary-inventory/) that have a
window refer to in our compiled objects, and what does #115 have there? The method and the tools are those of
[RE-001-node115-vaults-operand-content](../RE-001-node115-vaults-operand-content/).

A registered window can be raw-equal although its source is wrong, because the bytes of relocation fields were put in from #115 or from
placements. **Such a value is not counted as proof here.** 14,432 of the 14,436 operands had such a field. "Equal" always compares the
object that our compiler referred to with the bytes of #115 at the address.

## Result

784 of 791 windows were built again. Of 14,436 operands 10,341 are equal by content and 907 by symbol name only. In 389 windows every
operand is in one of these two groups.

| Class | data | call | GOT | put in later | Meaning |
| --- | ---: | ---: | ---: | ---: | --- |
| equal | 3,892 | 3,227 | 1,686 | 8,803 | same bytes, table, `Location` or function body, and equal operands below it |
| only the build path | 736 | 774 | 26 | 1,536 | the same panic `Location` (file, line, column) with another directory in front, directly or below a callee |
| external symbol of the same name | 0 | 0 | 907 | 907 | the build imports the function; the registry has the same symbol at the address in #115 (name only) |
| path or line differs | 110 | 0 | 0 | 110 | a panic `Location` of another file or line |
| same function by name | 0 | 339 | 75 | 412 | the same function, compiled to another body, in it or below it |
| same generic by name | 0 | 505 | 1 | 506 | the same generic function for another or an unknown type |
| equal body, below it differs | 8 | 790 | 59 | 857 | the callee has the body of #115, but an operand of it does not |
| equal body, below it open | 0 | 604 | 0 | 604 | the same, but not decided |
| own stand-in, another body | 26 | 396 | 29 | 451 | our callee, vtable or initializer is a stand-in with other code |
| differs | 0 | 114 | 0 | 114 | another content |
| open | 2 | 0 | 2 | 4 | not decided |
| no build has this body | 20 | 63 | 45 | 128 | no build of this packet gives the window |
| all | 4,794 | 6,812 | 2,830 | 14,432 | |

The [operand audit](../RE-001-node115-five-operand-audit/) had 3,393 data operands of these windows without a compiled content: 3,252 are now
equal (604 of them with another directory in front of a source path), 134 were built and are not equal or not decided, 7 have no build. All
28 operands that differed or were a placeholder there are equal now. 150 windows are not in that audit.

No data operand of a built window has another text or constant than #115 any more. `names/build.sh` was needed for that: it builds a committed harness with two names of
#115, and `growth.rs` compiles one text. **These three names are read from #115 and do not follow from the build:** `Ntl` (`0x18ba300`, `0x3044630`,
`0x488eca0`), `UsdcNtlScaleSerde(f64, Token)` (`0x4801c00`) and `enum GrowthMode` (`0x292c710`, `0x3c4d5d0`, `0x5a2f2b0`).

## Not equal, and why

- *Path or line differs* (110 data operands): 59 are in `serde_json` or another published crate, where the harness uses another version than #115 (the
  slice panic is at `read.rs:570:9` in #115 and in version 1.0.152, at 597:9 in 1.0.154). 51 are lines of `l1/src`, whose source is not known in full. They were not fitted.
- *Another quantity type.* These readers were compiled for one private quantity and serve another in #115; the vtable of the error text shows which: `NtliPriv` (`0x23bb560`,
  `0x23bb620`, `0x23bb6e0`, `0x41fca90`, `0x41fcce0`, `0x41fcda0`), `SziPriv` (`0x25cdac0`), `BigNtlPriv` (`0x25cefa0`, `0x25dfb60`, `0x41fd6d0`, `0x41fd790`, `0x50b5fd0`), `SzPriv` (`0x2b93c70`,
  `0x2b94050`, `0x4216900`, `0x4217050`). For `0x25dfb60`, `0x4216900` and `0x4217050` the type is right and only the text function has another body.
  `0x269d730`, `0x269de40`, `0x269e4d0` and `0x46a8200` have the same cause one level lower.
- *Own stand-in*: the initializer of the static at `0x64f01c0`, the default of a user row (`0x64fd958`), drops of records that only have the layout, and helpers that only have the signature.
- *Same function or generic by name*, *equal body, below it differs*: other choices of inlining between crates, or `write_uint`, `collect_seq` and
  `serialize_entry` for another type. Those callees are not shown to be the ones of #115 here.

No build of this packet gives these 7 windows; their operands stay open: `0x46e0840`, `0x50ebe40`, `0x529f210`, `0x4217e60`, `0x3c476a0`, `0x4197630`, `0x4153a80`.
`0x38d9ee0` and `0x421b2e0` have no matching window and are not in the table.

## Harness

[builds/](builds/) holds the build kit. A build called `v-NAME` is a command of `builds/steps.tsv`, run by `builds/step.sh NAME`; `a-NAME` is a command of
[RE-004-node115-assets-data-objects](../RE-004-node115-assets-data-objects/), run by `builds/data-step.sh NAME`. Both run without network and end with `cap.py`, which pairs the compiled functions
with the windows (whole body equal outside relocation fields; #115 is used only for this) and keeps what they refer to, down to eight calls. `load.py` reads the registry,
`stdfix.py` adds the published body of every std function, `pack.py` picks the builds. rustc 1.95.0, `x86_64-unknown-linux-gnu`. A window can have several builds; the line shows the first
that is equal. Steps that were not picked are not listed.

A callee is equal if its body is equal outside its own operands and these are equal as well, down to the end. Of std functions only the body and the bodies they call are compared.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), `tests/test_assets_operand_content_115.py`
- Proof of change: `counts.json` and `operands.tsv.gz` are computed again from `compiled.json.gz` and the ELF. Controls: address moved by one 1,979 tried, 0 still equal; byte of a callee 3,693 tried, 0 still equal; byte of a text or constant 2,257 tried, 0 still equal; jump table entry 217 tried, 0 still equal; line of a Location 821 tried, 0 still equal; text behind a pointer 716 tried, 0 still equal.
- Runtime logs: [offline.log](offline.log). Static comparison only. The node was not run.

```sh
python3 -B research/work-items/RE-001-node115-assets-operand-content/content.py
```

## Limits

- `compiled.json.gz` keeps bodies as hashes. The check does not compile; a new build needs `builds/`.
- 3,188 operands are neither equal by content nor by name. The registry rows are not changed by this packet.
- Names of functions in #115 come from the registry. "Same by name" is as good as that name.

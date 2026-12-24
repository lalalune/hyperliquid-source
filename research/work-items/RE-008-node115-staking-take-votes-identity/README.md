# RE-008 #3928: jailing tracker vote drain, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `take_votes` | `0x3676a30..0x3676c32` | 514 | 14 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and so are the
CFI and the 60-byte exception table. Each relocation's target destination is checked
separately. The linked bytes are not claimed equal. The name is ours. This function had no
registered window before.

## Behavior

The tracker maps a target address to a 40-byte row: an inner map plus eight more bytes. The
inner map has a zero-sized key and holds two containers, votes by voter and a time index. The
function removes the target's row, removes the inner entry, drops the time index and returns
the votes. A target without an inner entry is still removed.

## What made it match

[An earlier packet](../RE-008-staking-take-votes-3676a30/) had the right size, but reserved
216 bytes of stack against 184. The saved row and the saved votes must share a slot, so:

- The row is bound with `let ... else`. `?` makes a second whole copy. LLVM merges the two and
  drops the lifetime markers, so the slot cannot be reused.
- A block ends the row's life before the inner removal.
- A borrow of the row's other field keeps the row whole. Without it the 40-byte copy disappears.

## Callees

The same build gives the outer `remove` (`0x3ce5ff0`, 950 bytes) and the ring drop
(`0x458e100`, 262 bytes). Both match outside their relocations and get no new credit here.

Three callees do **not** match in this build: the inner `remove` (`0x3ce63b0`, 864 bytes here
against 880), the tree drop (`0x3931db0`, 194 against 201) and the tree step (`0x390feb0`, same
size, not compared here; the earlier packet found differences). Their destinations are checked.
The two drops used while unwinding (`0x36cdf70`, `0x36d5620`) were not compared in this build.

## Not claimed

- `next_time` and `next_vote` are scaffolding. They keep the tree steps shared functions.
- The source is one form that gives these bytes. Equivalent spellings do too, and the
  original's text is unknown.
- 4, 8 and 16 codegen units reproduce the bytes; 5 does not. The original's layout is unknown.
- The row's last eight bytes, the time encoding and all original names remain unknown.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-take-votes-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_take_votes_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects six source edits.

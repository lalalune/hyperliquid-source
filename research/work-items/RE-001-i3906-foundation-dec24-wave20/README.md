# RE-001 / #3906: foundation, wave 20: two list drops, 0x3da5ac0 and 0x3da6cd0 (719 B)

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), both
`<alloc::vec::Vec<T> as Drop>::drop`. Each rebuilt function has the size of the whole FDE and equals it in all bytes outside
its operands, and all operands are proven.

| Node function | Bytes | Group | Row |
| --- | ---: | ---: | ---: |
| `0x3da5ac0` | 361 | 40 bytes, list at +0x10 | 648 bytes |
| `0x3da6cd0` | 358 | 32 bytes, list at +0x08 | 632 bytes |

RE-001-i3906-paired-tag-loops had 296 and 309 bytes for them and measured the offsets used here.

## What was missing

- The lists are `Option<Vec<_>>`. Its drop compares the capacity word with 2^63 and then with zero, as the node does. The
  earlier `Cow` model folds the two tests into one signed comparison. This also answers that packet's open question about
  capacity words above 2^63: `Option<Vec<_>>` has no such value.
- A row has two equal halves of 0x120 bytes, at +0x30 and +0x150. Each half drops the list at its +0x88 first, then the list
  at +0x28 of an optional part at its start. The part's first word is 0 or 1, and 2 when the part is absent.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`. No dependency other than the
  harness itself. Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

The harness types are layout stand-ins: names, the plain words between the lists, and the item type (32 bytes, no drop of its
own) are not established.

## Registry

This packet registers nothing. The ranges are held by two extent-mismatch rows in
`research/byte-windows/foundation-paired-tag-loops.json`, a shard of another contributor. `proposed-windows.json` has the rows
that can replace them. No component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.

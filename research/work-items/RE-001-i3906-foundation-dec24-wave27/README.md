# RE-001 / #3906: foundation, wave 27: cancelling every order in one status

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has the
size of the whole FDE and equals it in all bytes outside its operands. Its source is `sweep` in `harness/l1/src/cancel.rs`.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x23fd480`, cancel every order in status 10 | 1,745 | 1,682 | first party |

## What it does

Arguments: exchange state, context, event list.

1. For every account of the map at `+0xe8` (20-byte user, 88-byte account), the `(user, id)` of each order in status 10 is added to a
   list by the callee `0x233c470`. The orders of an account are a map of the same type at `+0x20` with 0xe0-byte rows.
2. The rows at `+0x80` (0x110 bytes each, holes allowed) are orders that wait. Those in status 10 (`+0x68`) are added with their user
   (`+0xf8`) and id (`+0xf0`).
3. Every listed order is cancelled by `0x23ce3e0` with the constant 2 as last argument, in the order in which it was found.
4. One event of 0x2b8 bytes is added at the end: variant 3, which holds a unit variant.

What status 10 and the constant 2 mean is not known. Names of functions, fields and types are inferred.

## What the form decides

The source alone does not decide the body; the codegen units of the crate do. Measured with this harness, score = share of equal
instructions:

| Codegen units of `up` | Bytes | Score |
| --- | ---: | ---: |
| 6 | 1,745 | 1.000 |
| 3 | 1,745 | 0.995 |
| 4, 5, 8 | 1,745 | 0.977 |
| 2 | 1,729 | 0.965 |
| 1 | 2,435 | 0.248 |

At 4, 5 and 8 units the only difference is the start of the descent into the account tree: the node clears the index, copies the node
pointer and clears the height; the other builds copy the pointer first. A separate probe with plain loops over a `BTreeMap` has the
node's order at 3 and 4 units and the other order at 1, 2, 5, 6, 8, 10, 12 and 16, from the same source. The map is a struct around the
two layouts, and `iter` has no inline attribute. These forms are sufficient, not proven to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no registry entry and the
  harness has no dependency outside this directory. Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Three panic locations are compared by file, line and column.
- 3 of 16 operands are not proven, because the harness has stand-ins or near misses for the callees: the extend `0x233c470` (438 bytes
  here, 437 in the node), the cancel function `0x23ce3e0` (8,730 bytes in the node, not registered) and the drop of the event type
  `0x2429fd0`.

Build devices, not claims about the node: six codegen units, `keep`, `user_gone`, the body of `cancel` and the other event variants.
No component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.

# RE-001 / #3906: foundation lower half, wave 16

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), two instances of
one source function. Each rebuilt function has the size of the whole FDE and equals it in all bytes outside its operands:
1,913 bytes, 1,786 raw-equal.

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x23f6680` | 939 | 875 | order counts of a user when a perp order leaves the book |
| `0x23f6a30` | 974 | 911 | the same for a spot order |

Callers: the cancellation finalizers `0x23ce3e0` and `0x23d0600`, and `0x23e0c90`. RE-006-node115-user-count-remove-narrow
described both functions and had a model of the first with the right size and other code. This packet completes it.

## What the match shows

- Arguments: the book, a 20-byte user by value, the order id and a word that is compared with 10.
- The user's row in the `IndexMap` at +0x968 is created if absent. Its count at +0x20 goes down by one unless it is zero.
- When the word is 10, the total at +0xa68 goes down the same way. If the `L1Map` at +0xa38 has the user, its count is read
  through a shared borrow (`entry.rs` 60:13). A count of 0 or 1 removes the row; a larger one is replaced by one less.
  The map and the total are reached through one borrow of a common structure.
- The order key joins the user's `BTreeSet` in the `L1Map` at +0x9f8, always, also when the counts were already zero.
- The key is an enum with a word-sized tag: 0 for perp, 1 for spot. The signed tag comparison in the second function is
  that of a derived `Ord`; the harness has four variants.
- The user hashes as its 20 bytes with no length prefix.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/*/vendor`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Four operands of each function are not proven, because the harness has other bodies for the callees: `IndexMap::hash`
  (355 bytes here, 363 in the node), `Entry::or_default` of the index map (519, 1,054), `L1Map::entry` at `0x2db7db0`
  (905, 1,096) and its `or_default` at `0x2423be0` (342, 327). The node's destinations are registered with those roles.

Build devices, not claims about the node: the codegen-unit count, the module `others`, and which accessors carry an inline
attribute. The harness compiles both functions to the same bytes at 6 and at 7 units. Names of types, fields and methods are
inferred, and the meaning of the value 10 is not known. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.

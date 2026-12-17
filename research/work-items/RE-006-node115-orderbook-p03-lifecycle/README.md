# RE-006: node 115 order lookup, cancel and peer cancel

- Component: `orderbook` (issue 3915, task RE-006)
- Target: Linux x86-64 `hl-node` 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which complete order-lifecycle FDEs in 0x58e0000..0x5912000 rebuild byte for byte from one typed book model?
- Claim: byte comparison for the listed windows. Names are inferred. No gate change.

## Result

20 complete FDEs, 25,556 B, 24,732 B raw-equal, no difference outside relocation fields. Each instance is built as its
own function with its own callees; no body is reused and no operand is filled in from the target. The bodies are object
code, not a linked image.

| FDE | Size | Rebuild | Meaning |
|---|---:|---|---|
| 0x58ebea0, 0x58ec190 | 743 | `find_t...` | terms of an order by user and id |
| 0x58e06e0, 0x58e0b40 | 1,112 | `cancel_t...`, user by value | cancel an order and its children |
| 0x58e0280, 0x58e0fa0 | 1,120 | `cancel_t...`, user by reference | same |
| 0x58f5c30, 0x58f6080, 0x58f64d0, 0x58f6920 | 1,093 | `sib_t...` | cancel the peer order unless it is in a set |
| 0x58e6960, 0x58e6f10 | 1,451 | `detach_t...` | clear the peer link of an order and of its peer |
| 0x58e4ec0, 0x58e5510 | 1,604 | `unparent_t...` | take the parent link, remove the order from its parent |
| 0x58e5b60, 0x58e6260 | 1,783 | `orphan_t...` | clear the parent link of every child |
| 0x58e4300, 0x58e48e0 | 1,497 | `pair_t...` | make two orders each other's peer |
| 0x58f7a30, 0x58f7f40 | 1,282 | `classify_t...` | missing, linked or plain |

## Observations

- Lookup: an id map at book +0 (24-byte entries, value at +0x10) gives an index into the slab at +0x80 (0x110-byte
  slots, first word 2 means empty). The slot user at +0xf8 must equal the caller user. If the id map has no entry, the user
  map at +0xe8 gives a 0x58-byte state whose map at +0x20 holds 0xd8-byte waiting orders keyed by id.
- Both maps are a sorted deque or a BTreeMap, selected by the word 0x8000000000000000 in the capacity field.
- Order terms start at slot +0x20. A waiting order holds them at +0, or at +8 when its first word is 2.
- Terms +0x10 and +0x20 are tagged words. The tag at +0x20 is compared with 1 as a full word, so it has at least three
  variants; variant 1 carries an order id. Terms +0x30 is a vector of child ids.
- Cancel returns 0 when the order is missing and 2 otherwise. It copies the child ids, cancels each one with the same
  reason, frees the copy, then calls the unlink body (0x58e1400, 0x58e1f40, 0x58e2a80 or 0x58e36c0).
- Peer cancel: when the tag at +0x20 is 1 and the id is in the passed set, only a lazy static at 0x64f01c0 is forced.
  Otherwise it calls 0x58e6960 or 0x58e6f10 and cancels the peer with reason 0xb. The set arrives as two registers
  (root, height), which the rebuild reproduces through LLVM argument promotion of a private method.
- Detach: sets the tag at +0x20 to 0. If it was 1, it looks the peer id up for the same user and sets the peer tag to 0 too.
  0x58e6960 is used with the by-reference cancels, 0x58e6f10 with the by-value ones.
- Unparent: the tagged word at +0x10 is the parent order id. It is taken (tag set to 0), then every copy of the order id is
  removed from the child vector of that parent, if the same user has it.
- Orphan: copies the child vector, then sets the tag at +0x10 to 0 in every child that the same user has.
- Pair: sets the tag at +0x20 to 1 and the other order id at +0x28 in both orders.
- Classify returns 0 when missing, 1 when the order is waiting, has children or has either tagged word set, else 2.

## Devices that are not recovered source

- Three codegen units. `mod w` in `book.rs` only adds weight to `alloc::raw_vec`, so that rustc keeps
  `RawVecInner::try_allocate_in` in its own unit and the book with the BTreeMap search in another. With one unit the capacity check in
  the four cancel bodies compiles to `setae` with constant -7 instead of `seta` with -8 (two bytes each).
- `target_feature(enable = "sse2")` on 0x58ec190, 0x58f7f40, 0x58e6f10, 0x58e5510, 0x58e48e0 and 0x58e5b60 keeps LLVM from merging them with their identical twins.
- `inline(always)` on the by-value lookup.
- The bodies of `index_of`, `dq_user`, `dq_wait` and `unlink` are placeholders; only their call boundary is modelled. The three search placeholders can panic: in the target
  their calls have landing pads, and with bodies that cannot unwind the orphan bodies compile differently.

## Unknown

Field names, the meaning of the reason codes, the role of the lazy static, and which market or exchange type each instance belongs
to. The callers of the by-reference cancel include the perp loop 0x5901dd0, so it is probably the perp book.
The type names `Perp`, `Spot`, `M` and `L` in `book.rs` follow that guess and are not recovered names.

## Checks

`functions.json` holds the labels. `bindings.json` lists, for each compiled symbol, the target address that its relocated fields
decode to, and the windows using it. `--verify` recomputes the table and requires a symbol named for an FDE to decode to that FDE.

```sh
N=research/work-items/RE-006-node115-orderbook-p03-lifecycle
python3 $N/census.py --verify --rebuild
python3 $N/census.py --negative
(cd $N && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_orderbook_p03_lifecycle_115.py
```

Next step: the unlink bodies 0x58e1f40 and 0x58e2a80, which these functions call.

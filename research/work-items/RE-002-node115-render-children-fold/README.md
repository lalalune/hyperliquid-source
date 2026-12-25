# RE-002 child rows of the order renderer: IntoIter<Order>::fold

Component `orderbook` (dependency `rust-alloc`), issue #11390. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which source compiles to the complete FDEs 0x58636e0..0x5863aab and 0x58662a0..0x586666b (971 B each)?

Result: one compiled body is relocation-qualified against both copies: 1,942 bytes in extent, 1,894 raw-equal,
8 relocation fields each, every field reaching the referent listed in `census.py` (`offline.log`).

## Observations

* Each copy is called once, from the Vec::from_iter bodies 0x5b304d0 (at 0x5b305a9) and 0x5b30830 (at 0x5b30909),
  which are already registered (node115-fromiter-rows-5b304d0 / -5b30830, stand-in types). Those are called from
  0x58ea6be and 0x58eb16e, inside the two 2,729-byte functions 0x58e9e20 and 0x58ea8d0 (unregistered).
* The fold calls 0x58e9e20 (first copy) or 0x58ea8d0 (second copy) once per element with (sret 0xa8 bytes, a word of
  the closure, pointer to a 0xc8-byte record) and copies the 0xa8-byte result into the output vector. So the two
  2,729-byte functions call themselves through this collect: they are the order renderer that
  [RE-006-node115-order-modify-events](../RE-006-node115-order-modify-events/) calls from rewrite_events
  (0x5938ac0 / 0x5938d40 -> 0x58e9e20) and models as a stand-in.
* Input elements are 0x48 bytes and have no drop (only the buffer is freed, size cap * 0x48); this is the size of the
  RE-006 Order. The closure has six words: the book pointer (passed directly), then pointers to a 20-byte user, the
  metadata pointer (stored directly), a pointer to a u64, a pointer to a 12-byte time, a pointer to an optional record.
* The 0xc8 record is filled at the RE-006 offsets: order at +0, an empty vector (0, 8, 0) at +0x48, the optional record
  at +0x60, metadata at +0x98, the u64 at +0xa0, time at +0xa8, user at +0xb4. The optional record is cloned for each
  element: None when its first word is 1 << 63; else 20 bytes at +0x20 and the word at +0x18 are read first, then a
  vector of 32-byte elements with alignment 8 (size limit isize::MAX - 7) is cloned with malloc + memcpy.
* Stores into the record go in the order order, user, metadata, ID, time, trigger, children.

## Source

`harness/` is the RE-006 harness with `src/render.rs` changed (and `render::<First>` named in modify.rs, a
second instance named in main.rs):

```rust
pub struct TriggerInfo { pub user: [u8; 20], pub word: u64, pub legs: Vec<[u64; 4]> }   // derive(Clone)
pub struct Entry<'a> { order, user, spot_meta, oid, time, trigger: Option<TriggerInfo>, children: Vec<Order<usize>> }
pub fn render<K: Kind>(book: &Book, e: Entry) -> Row {
    let Entry { time, order, user, spot_meta, oid, trigger, children } = e;
    ...
    let kids: Vec<Row> = children.into_iter()
        .map(|order| render::<K>(book, Entry { order, user, spot_meta, oid, time, trigger: trigger.clone(), children: Vec::new() }))
        .collect();
    ...
}
```

The two harness instances of the fold compile to identical bytes (relocation fields zeroed), so each node copy is
compared against that body; the referent check ties each copy to its own render (0x58e9e20 / 0x58ea8d0).

## Inferences (not proven)

* Names, the meaning of the optional record (called TriggerInfo here) and of its fields are guesses; only sizes,
  offsets, clone order and alignment are observed. Row and the rest of render's body are stand-ins.
* The node has two render instances with parallel callers (0x58fb61e, 0x58fc1db, 0x58fef1e, 0x58ffadb vs 0x58fd232,
  0x58fde51, 0x5900b32, 0x5901751); the generic parameter K is only a device for producing two instances.
* RE-006 gives the declaration order of Entry with time first. With time first this fold stores time before the order
  and does not match (controls.sh). The RE-006 rewrite_events bodies were also compared from this harness during the
  work (normalised instruction diff, no difference); that comparison is not part of this packet's census.

## Controls (controls.sh, output in offline.log)

| Change | Result |
| --- | --- |
| committed source | 971 B each, both folds match |
| Entry declared with time first (the RE-006 order) | 971 B, no match (time is stored before the order) |
| legs: Vec<[u8; 32]> | 933 B, no match (alignment-1 size check) |
| TriggerInfo declared {legs, word, user} | 981 B, no match (the clone copies the vector first) |

## Reproduce

```sh
bash research/work-items/RE-002-node115-render-children-fold/build.sh work/render-children-fold
python3 research/work-items/RE-002-node115-render-children-fold/census.py --write work/render-children-fold/a work/render-children-fold/b
python3 research/work-items/RE-002-node115-render-children-fold/census.py --reached
python3 research/work-items/RE-002-node115-render-children-fold/census.py
bash research/work-items/RE-002-node115-render-children-fold/controls.sh work/render-children-fold-controls
```

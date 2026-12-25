RE-006 · user-side FlatMap: collect, and_then_or_clear and inner-iterator drop (0x5b838c0, 0x5b293d0, 0x5b1b100)
===

Linux x86-64 hl-node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The exchange user-info function 0x547ddf0 (owners table: assets, lead) calls the collect 0x5b838c0 twice. That
collect calls `FlatMap::next` 0x5acf660, which calls 0x5b293d0 three times (front, new front, back) and the lookup
0x58ef290 once. [crate/](crate/) models the iterator, and [build.sh](build.sh) builds it with rustc 1.95.0, ThinLTO,
codegen-units 2, jemalloc and `-C save-temps`. The vendored indexmap root is remapped to the node's
`z_vendor/indexmap` path, so the panic Location file text is the node's.

Observations (all from [offline.log](offline.log))
---

| target | bytes | instance | outside relocations | relocation fields bound | window |
|---|---|---|---|---|---|
| 0x5b838c0..0x5b83b4e | 654 | `Vec<(u64, u64)>::from_iter` (SpecFromIterNested) of the FlatMap | equal | 21/23 | new |
| 0x5b293d0..0x5b298cd | 1,277 | `core::iter::adapters::flatten::and_then_or_clear` with `Sided::next` inlined | equal | 19/19 | new |
| 0x5b1b100..0x5b1b1e6 | 230 | `drop_in_place::<Sided<Flatten<option::IntoIter<FilterMap<btree_map::IntoIter<u64, ()>, _>>>>>` | equal | 8/8 | new |
| 0x5b0e280..0x5b0e308 | 136 | `drop_in_place::<FlatMap<..>>` | equal | 6/6 | already registered (node115-p08-small-drops-5b0e280) |

- The two unbound fields are the collect's calls to 0x5acf660. That function is not registered, and this crate's
  `FlatMap::next` is 473 B against 465 B (`control unmodified`). It is a near miss and is not registered here.
- [match.py](match.py) `--verify` rechecks [match.json](match.json) and [rebuilt.bin](rebuilt.bin) without a build.
  rebuilt.bin holds the objects as compiled; no field is filled from the target. A destination is bound when it
  is a registered node115 window start, a record of this packet, a .got entry whose .rela.dyn entry matches the
  callee, or a `core::panic::Location` with equal file text, line and column (indexmap `map.rs` 762:26 in
  0x5b293d0). The reproduce check compares bytes and relocation fields, not binding results, so a later
  registration of 0x5acf660 does not change it.
- A second build into a fresh directory gives the same bytes and named relocations (`--object`).
- Negative control: codegen-units 16 gives a 601 B collect, no out-of-line `and_then_or_clear` or inner drop,
  and a 105 B FlatMap drop. None of them is equal.
- Layout seen in the target and reproduced by the types: inner iterator 0x158 B. Its inner `Flatten` front and
  back sit at +0 and +0x68, tag 2 is `None` and tag 3 is `Option<inner>::None`. The `option::IntoIter` sits at
  +0xd0. Side values `[u64; 2]` sit at +0x138, compared with +0x148 and indexed by the negated slot flag at
  slot+0xd2. The yielded value is +0x150, with slot+0xf0 next to it. The FlatMap's `vec::IntoIter<(usize, &Book)>`
  sits at +0x2b0, and its closure captures entries (32-byte rows, the first 16 bytes are the sides), user and v.

Source shapes that the bytes depend on (each was needed in this build)
---

- The side filter is a hand-written `Iterator` (`sided::Sided`) whose `next` is
  `let s = self.it.find(..)?; Some((self.x, s.c))`. A `filter_map` adapter or a `find_map` closure yields
  other code or register choices.
- `Sided` sits in its own module. At codegen-units 2 its `next` is inlined into `and_then_or_clear` only at
  ThinLTO import, which keeps `and_then_or_clear` out of line as in the node.
- `drop_in_place::<Sided<..>>` has a second direct user (`probe3` through `sided::discard`). Without it, LLVM
  inlines it into the `Option` drop glue, and every caller differs by the missing `cmp tag, 3` checks.
- The FlatMap closure reads the entry's sides before building the struct literal, and `*v` inside the literal
  after `lookup`. This sets the capture order and the load after the call.
- `probe` and `probe2` collect the same `rows` type, giving the collect two callers as in the node.

These are build devices of the model. They are not claims about the node's source names or modules.

Inferences
---

- Owner: the only first-party caller chain is 0x547ddf0 → 0x5b838c0 → 0x5acf660 → 0x5b293d0, in exchange
  user-info code that the owners table assigns to `assets`. 0x5b0e280 is registered under `assets` too. The
  code is std/alloc generic instances, so the windows carry `dependency` rust-alloc (collect) and rust-core
  (and_then_or_clear, drop glue). The owners-table rows naming crate:indexmap (0x5b293d0, from its indexmap
  Location) and abci (0x5b1b100, inventory only) are not supported by the callers.
- The filter uses the same book lookup as [RE-006-i3915-user-slot-extend](../RE-006-i3915-user-slot-extend/):
  index map position, slot state 2, and the 20-byte user at slot+0xf8. The `Book`, `Slot` and `ByUser`
  models are copied from there.

Unknowns / limits
---

- `lookup` (0x58ef290, orderbook) is an opaque stand-in that only gives the return type. The real
  function and its id-map source are not modelled or compared.
- `FlatMap::next` 0x5acf660 still differs: this build tail-calls the back `and_then_or_clear`, duplicates one
  epilogue and keeps a dead tag store into the temporary.
- Type and field names are not established.

Static analysis only; no node or visor binary was executed. MIT.

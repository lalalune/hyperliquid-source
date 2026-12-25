# RE-001 #3906 · L1Map<Address, (BTreeMap<Address, ()>, u64)> removal behind the shared Error (0x3bf12b0)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One complete #115 function, the FDE 0x3bf12b0..0x3bf173d (1,165 B), matches a Rust 1.95.0 ThinLTO
build of [src/lib.rs](src/lib.rs): 1,128 of 1,165 bytes are raw-equal and there are no differences
outside the ten relocation fields. packet.py resolves eight fields to equal destinations and two to
registered standard-library copies (`operands`: 8 equal, 2 registered). 66 one-bit changes and one
one-byte shift are rejected. All numbers are in [offline.log](offline.log); per-field records are
in [records.json](records.json).

```rust
pub struct Address(pub [u8; 20]);   // derives Ord: memcmp of 20 bytes
pub type InnerTree = BTreeMap<Address, ()>;
pub type Value = (InnerTree, u64);
pub type Map = L1Map<Address, Value>;

pub fn address_map_remove(m: &mut Map, k: &Address) -> Result<(), Error> {
    if m.remove(k).is_none() { return Err(Error::E295) }
    Ok(())
}
```

`Error` is the 418-variant layout of RE-001-i3925-vaults-error-drop (`src/tags.rs`, unchanged).
[src/l1_map.rs](src/l1_map.rs) is a copy of RE-001-node115-alt-l1map-insert/src/l1_map.rs with one
added line, `#[inline]` on `L1Map::remove` (the diff is in offline.log). `outer_rows` and
`inner_rows`, never-inlined `into_iter().collect()` consumers of the two tree types, follow the
shared-findings rule that a second consumer makes rustc inline `BTreeMap::drop` as #115 does.

## Observations (#115)

- [tools/xrefs.py](tools/xrefs.py): one R_X86_64_RELATIVE slot (0x64e7930) holds 0x3bf12b0 and six
  `call [rip+disp32]` sites use it: 0x2be57ad, 0x2c77dff, 0x54b0042, 0x54bc722, 0x561074f, 0x56111df.
  No rel32 call or jump targets the function.
- The body tests the L1Map tag (`neg` of word 0, overflow only for the tree niche), searches the tree
  with 20-byte memcmp keys through the GOT, or calls the registered VecDeque `binary_search_by`
  (0x4554610) and removes the row in place (wrap_copy 0x45717d0). Tree hits go through the registered
  `OccupiedEntry::remove_kv` copy at 0x37120d0. After a tree removal below 32 rows it collects the tree
  back into the ring (0x3dcee80) and drops the emptied tree (0x393c300).
- A removed value is dropped by an inline `dying_next` loop (0x39094e0) over the inner BTreeMap.
  A missing key stores tag 0x127 (variant 295); success stores the Ok niche 0x1a2.

## Inferences and unknowns

- Component: exchange. The callers are unregistered functions in the exchange address bands that pass
  state fields at +0x4018, +0x4810 and +0x4b88. This is an inference from address and caller shape,
  not from a symbol or string.
- Types: the map type is the one named in the label of the registered window 0x3884c80
  (`FromIterator` of `BTreeMap<state::Address, (BTreeMap<state::Address, ()>, u64)>`, a callee of the
  sibling 0x3bf1740), not read from this body. The body alone fixes a 20-byte memcmp key, a 32-byte
  value with a BTreeMap in its first 24 bytes and inner entries without destructors. Which exchange
  field holds the map, and the name of variant 295, are unknown.
- Negative controls in offline.log: without the added `#[inline]` the function is 186 bytes (remove
  stays out of line); without the second consumers 994 bytes; with `match ... { Some(_) => Ok(()) }`
  1,157 bytes. The `#[inline]` may stand for a different inlining context in the original crate.
- 0x3dcee80 (the ring collect) compares equal here but is on the rust-alloc part lists, so it is not
  registered by this packet.

## Replay

```sh
packet=research/work-items/RE-001-node115-p06-address-map-remove
bash $packet/build.sh "$TMPDIR/amr"        # cargo +1.95.0 build --release --offline --locked
python3 -B $packet/tools/packet.py $packet --rebuild --objects "$TMPDIR/amr/objects"
python3 -B $packet/tools/packet.py $packet --check
python3 $packet/tools/xrefs.py
```

`--check` needs only the target and bodies.bin. packet.py, relmatch.py, relnode.py, relobj.py and
cmpsym.py are copies of RE-001-node115-p06-batch-modify-delay/tools; xrefs.py is the millis-error one
with the address changed. New code is MIT.

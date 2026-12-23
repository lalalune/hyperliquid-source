# RE-001 #3906 · base/src/l1_map L1Map::insert family, out-of-line monomorphizations (0x3cdd700)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One complete #115 function, the FDE 0x3cdd700..0x3cddd4a (1,610 B), matches a Rust 1.95.0 ThinLTO build
of this crate outside its 26 relocation fields: 1,515 of 1,610 bytes are raw-equal and there are no other
differences. packet.py resolves 22 fields to equal destinations, 2 to registered windows of the same
standard-library callee shape, and 2 to the #115 panic Location base/src/l1_map/entry.rs:64:17, where the
build Location names the model file instead (outcome location). 93 one-bit changes and one one-byte shift
are rejected. All numbers are in [offline.log](offline.log).

The key and value types are layout stand-ins: a 20-byte Copy key compared as bytes and an 88-byte value
Profile { a: String, b: String, c: [u64; 5] }, read from #115 (20-byte key copies, 0x58-byte value copies,
0x70-byte rows, the value drop 0x3d11330 freeing buffers at +0 and +0x18). The real type names are unknown.

## Source form

- [src/l1_map/entry.rs](src/l1_map/entry.rs) holds Entry / VacantEntry / OccupiedEntry (the #115 panic
  Location names base/src/l1_map/entry.rs, so they live in a submodule); [src/l1_map/mod.rs](src/l1_map/mod.rs)
  holds L1Map. Both are the RE-001-node115-p06-multisig-set l1_map.rs split in two, with one change:

        pub fn insert(&mut self, key: K, value: V) -> Option<V> {
            match self.entry(key) {
                Entry::Vacant(entry) => { entry.insert(value); None }
                Entry::Occupied(mut entry) => Some(entry.insert(value)),
            }
        }

- VacantEntry::insert_entry keeps the Large-arm form of RE-001-node115-p06-multisig-set
  (let mut occ = entry.insert_entry(value); let _ = occ.get_mut(); OccupiedEntry::Large(occ)), which gives
  the #115 frame.
- put_a / put_b in l1_map/mod.rs call insert twice each and drop the result, as the two #115 callers do; this
  keeps insert out of line. The source forms tried are listed at the end of offline.log. The get_mut borrow and
  the module split are forms found by search that reproduce the code, not claims about the original text.

## Observations (#115)

- [tools/xrefs.py](tools/xrefs.py): rel32 calls from 0x3c3d96f and 0x3c3e9bc (unregistered functions near the
  staking code at 0x3c33520); no RELATIVE slot holds 0x3cdd700.
- Callees: VecDeque binary_search_by 0x4554cb0, VecDeque::insert_mut 0x4549ea0, btree VacantEntry::insert_entry
  0x3711030, from_iter 0x3894aa0 (promotion), 0x3db1470 / 0x3934a00 (demotion), value drop 0x3d11330.

## Inferences and unknowns

- Owner: base/src/l1_map generic code (foundation); the instance is used by staking callers. The value type
  name and the meaning of its fields are not known.

## Reproduce

    bash research/work-items/RE-001-node115-p06-l1map-insert-family/build.sh $TMPDIR/pk
    python3 -B research/work-items/RE-001-node115-p06-l1map-insert-family/tools/packet.py \
        research/work-items/RE-001-node115-p06-l1map-insert-family --rebuild --objects $TMPDIR/pk/objects
    python3 -B research/work-items/RE-001-node115-p06-l1map-insert-family/tools/packet.py \
        research/work-items/RE-001-node115-p06-l1map-insert-family --check

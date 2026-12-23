# RE-001 #3906 · base/src/l1_map L1Map::insert family, out-of-line monomorphizations (0x3cdd700, 0x3cde740, 0x3cdbf10, 0x3cdad90, 0x3ce1720)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

# Result

Five complete #115 functions, 6,906 B in all, match a Rust 1.95.0 ThinLTO build of this crate outside their 115
relocation fields: 6,477 bytes are raw-equal and there are no other differences. packet.py resolves 86 fields to
equal destinations, 19 to registered windows of the same standard-library callee shape, and 10 to the #115 panic
Location base/src/l1_map/entry.rs:64:17, where the build Location names the model file instead (outcome
location). 387 one-bit changes and 5 one-byte shifts are rejected. All numbers are in [offline.log](offline.log).

| FDE | bytes | instance (stand-in types) | #115 callers |
|---|---|---|---|
| 0x3cdd700 | 1,610 | L1Map<[u8; 20], Profile>, Profile = String, String, [u64; 5] (value drop 0x3d11330) | 0x3c3d96f, 0x3c3e9bc |
| 0x3cde740 | 1,461 | L1Map<String, String> | 0x44c2a75 |
| 0x3cdbf10 | 1,482 | L1Map<[u8; 20], V80>, V80 = String, L1Map<u64, [u64; 3]>, [u64; 3] (value drop 0x3d11b20) | 0x420d885 |
| 0x3cdad90 | 1,294 | L1Map<BridgeEpoch, EpochState> of RE-001-node115-p06-epochstate-pop-first | 0x36cae11 |
| 0x3ce1720 | 1,059 | L1Map<u64, BTreeSet<[u8; 20]>> (value drop 0x392ea10, 232-byte leaves) | 0x420b950, 0x420bd3b |

The key and value types are layout stand-ins read from #115 (key copies and compares, value copy sizes, row
strides, the value drops). The real type names are unknown, except where the earlier packet named them.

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
- 0x3cdd700 ends without returning the Option sret pointer, so its insert is internal to its callers: put_a /
  put_b in l1_map/mod.rs call it twice each and drop the result. The other four return the sret pointer in rax,
  so they are non-internal functions: lib.rs takes their addresses in keep() and calls them from put_c, put_e,
  put_k, put_l (without the address the build lacks only that mov rax, offline.log).
- The source forms tried are listed at the end of offline.log. The get_mut borrow and
  the module split are forms found by search that reproduce the code, not claims about the original text.

## Observations (#115)

- [tools/xrefs.py](tools/xrefs.py): rel32 call sites as in the table (0x3c3d96f and 0x3c3e9bc are unregistered
  functions near the staking code at 0x3c33520; 0x36cae11 is inside the staking snapshot step 0x36cab90); no
  RELATIVE slot holds any of the four.
- Callees of 0x3cdd700: VecDeque binary_search_by 0x4554cb0, VecDeque::insert_mut 0x4549ea0, btree VacantEntry::insert_entry
  0x3711030, from_iter 0x3894aa0 (promotion), 0x3db1470 / 0x3934a00 (demotion), value drop 0x3d11330.

## Inferences and unknowns

- Owner: base/src/l1_map generic code (foundation); the instances are used by staking and other callers. The
  value type names (except EpochState) and the meaning of their fields are not known.

## Reproduce

    bash research/work-items/RE-001-node115-p06-l1map-insert-family/build.sh $TMPDIR/pk
    python3 -B research/work-items/RE-001-node115-p06-l1map-insert-family/tools/packet.py \
        research/work-items/RE-001-node115-p06-l1map-insert-family --rebuild --objects $TMPDIR/pk/objects
    python3 -B research/work-items/RE-001-node115-p06-l1map-insert-family/tools/packet.py \
        research/work-items/RE-001-node115-p06-l1map-insert-family --check

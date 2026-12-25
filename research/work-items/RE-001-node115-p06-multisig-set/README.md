# RE-001 #3906 · L1Map<Address, (BTreeMap<Address, ()>, u64)> users-and-threshold insert behind the shared Error (0x3bf1740)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One complete #115 function, the FDE 0x3bf1740..0x3bf1e15 (1,749 B), matches a Rust 1.95.0 ThinLTO
build of [src/lib.rs](src/lib.rs) outside its 24 relocation fields: 1,657 of 1,749 bytes are
raw-equal and there are no other differences. packet.py resolves 15 fields to equal destinations,
7 to registered standard-library windows (the probe's own callees are other monomorphizations), and
2 to the #115 panic Location base/src/l1_map/entry.rs:64:17, where the build's Location names the
model file instead (outcome location, both values in records.json). 99 one-bit changes and one
one-byte shift are rejected. All numbers are in [offline.log](offline.log).

    pub fn address_map_set_users(m: &mut Map, user: &Address, users: InnerTree, threshold: u64) -> Result<(), Error> {
        if threshold == 0 || threshold > users.len() as u64 { return Err(Error::E290) }   // tag 0x122
        if users.len() > 10 { return Err(Error::E294) }                                    // tag 0x126
        let value = (users, threshold);
        match m.entry(*user) {
            l1_map::Entry::Vacant(e) => { e.insert(value); }
            l1_map::Entry::Occupied(mut e) => { e.insert(value); }
        }
        Ok(())
    }

The crate is the one of RE-001-node115-p06-address-map-remove (same Error model, same collect
consumers, same address_map_remove), renamed. [src/l1_map.rs](src/l1_map.rs) is a copy of
RE-001-node115-alt-l1map-insert/src/l1_map.rs with these changes (diff in offline.log): an inline
attribute on L1Map::remove, insert and entry; plain inline instead of inline(always) on
VacantEntry::insert and insert_entry; insert = self.insert_entry(value).into_mut(); insert_entry as a
match whose Large arm is

    let mut occ = entry.insert_entry(value); let _ = occ.get_mut(); OccupiedEntry::Large(occ)

The get_mut borrow is a source form found by search, not a claim about the original text: it keeps
the btree temporary out of MIR GVN, so its storage markers stay in the Large arm and LLVM gives it
the same stack slot as the Small (key, value) tuple, as #115 does. offline.log lists the forms tried.

## Observations (#115)

- [tools/xrefs.py](tools/xrefs.py): one R_X86_64_RELATIVE slot (0x64e7f18) holds 0x3bf1740; three
  call [rip+disp32] sites use it (0x2c785c0, 0x5610f10, 0x56119a0). No rel32 call targets it.
- Arguments: rdi = 112-byte Result<(), Error> out-pointer, rsi = map, rdx = 20-byte key, rcx = the
  BTreeMap by pointer, r8 = u64. Error tags 0x122 (threshold - 1 >= len) and 0x126 (len > 10); on
  both error paths the tree is dropped through dying_next; Ok is the niche tag 0x1a2.
- Owner: exchange, like 0x3bf12b0 (same map type; callers in exchange handlers).

## Inferences and unknowns

- The value is likely the multi-sig (authorized users, threshold) record, but no string or type name
  confirms it, so the label does not say so.
- The real base crate keeps Entry types in base/src/l1_map/entry.rs (from the Location); this model
  keeps them in one file, which only changes the two Location data fields.

## Reproduce

    bash research/work-items/RE-001-node115-p06-multisig-set/build.sh OUT
    python3 -B research/work-items/RE-001-node115-p06-multisig-set/tools/packet.py research/work-items/RE-001-node115-p06-multisig-set --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-001-node115-p06-multisig-set/tools/packet.py research/work-items/RE-001-node115-p06-multisig-set --check

Test: tests/test_p06_multisig_set_115.py.

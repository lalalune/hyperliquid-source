# RE-001 #3906 · L1Map<Address, (BTreeMap<Address, ()>, u64)> users-and-threshold insert, unmatched same-extent candidate (0x3bf1740)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result (partial)

The complete FDE 0x3bf1740..0x3bf1e15 (1,749 B) and a Rust 1.95.0 ThinLTO build of
[src/lib.rs](src/lib.rs) (address_map_set_users) have the same length and the same instruction
sequence apart from stack offsets: 1,615 of 1,749 bytes are raw-equal and 42
bytes differ outside the 24 relocation fields. This is not a match. The window is registered as an
unmatched same-extent candidate so that the function has a comparison window; the relocation fields
were not resolved. All numbers are in [offline.log](offline.log).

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
RE-001-node115-alt-l1map-insert/src/l1_map.rs with an inline attribute on L1Map::remove, insert and
entry, a match-bodied VacantEntry::insert_entry and VacantEntry::insert written as
self.insert_entry(value).into_mut() under a plain inline attribute (diff in offline.log).

## Observations (#115)

- [tools/xrefs.py](tools/xrefs.py): one R_X86_64_RELATIVE slot (0x64e7f18) holds 0x3bf1740; three
  call [rip+disp32] sites use it (0x2c785c0, 0x5610f10, 0x56119a0). No rel32 call targets it.
- Arguments: rdi = 112-byte Result<(), Error> out-pointer, rsi = map, rdx = 20-byte key, rcx = the
  BTreeMap by pointer, r8 = u64. Error tags 0x122 (threshold - 1 >= len) and 0x126 (len > 10); on both
  error paths the tree is dropped through dying_next; Ok is the niche tag 0x1a2.
- Vacant path: Small = VecDeque insert_mut of the (key, value) tuple at rsp+0x80; Large = btree
  VacantEntry::insert_entry with its 32-byte sret at rsp+0x80, then the L1Map into_mut tag test on that
  slot and a bounds check (panic Location 0x647dc88) shared with the Small path (mov rax, rbx; jmp).

## What differs (inference from the compiled IR, see offline.log)

- Frame 0x128 in the build, 0x108 in #115, so most stack offsets differ. In the build's MIR, GVN turns
  the btree OccupiedEntry temporary into a copy and drops its StorageLive/StorageDead, and the inliner
  then gives the sret slot and the value copy lifetimes over both vacant arms; #115 reuses the sret slot
  for the Small tuple. The same frame-slot difference blocks the L1Map insert family on the foundation
  part lists (0x3cdd700 and siblings).
- With inline(always) on VacantEntry::insert the build also stores the 4-byte key tail first (1,605 B
  raw-equal); the plain inline attribute removes that difference.
- Probed and rejected source forms are listed in offline.log.

## Unknowns

- The source form that gives the btree temporary a Large-only lifetime.
- Whether the value is the multi-sig (authorized users, threshold) record: the checks fit, but no
  string or type name confirms it, so the window label does not say so.

## Reproduce

    bash research/work-items/RE-001-node115-p06-multisig-set/build.sh OUT
    python3 -B research/work-items/RE-001-node115-p06-multisig-set/tools/candidate.py research/work-items/RE-001-node115-p06-multisig-set --write --objects OUT/objects
    python3 -B research/work-items/RE-001-node115-p06-multisig-set/tools/candidate.py research/work-items/RE-001-node115-p06-multisig-set --check

Test: tests/test_p06_multisig_set_115.py (check numbers and MANIFEST).

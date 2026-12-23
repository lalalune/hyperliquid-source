RE-002 · BTreeMap clone_subtree, 16-byte key and 40-byte value (issue 11390)
===========================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; addresses are ELF VAs,
ends exclusive.

Result
------

One rustc 1.95.0 function, `<BTreeMap<K, V> as Clone>::clone::clone_subtree`, is relocation-qualified against two
complete #115 FDEs (shape 76c49ff55f, 1,175 bytes each):

| start | end | raw-equal | callers (non-recursive) |
|---|---|---|---|
| 0x245c420 | 0x245c8b7 | 1,076 | 0x2cd8720 |
| 0x5224ba0 | 0x5225037 | 1,075 | 0x565b440, 0x5b45e30 |

Total 2,350 bytes, 2,151 raw-equal; every byte outside the 25 relocation fields per body is equal (`census.py`,
`offline.log`). Both builds in `build.sh` give the same body.

Method and limits
-----------------

* Observed: leaf nodes are 0x278 bytes and internal nodes 0x2d8; keys are 16 bytes at +0 and values 40 bytes at
  +0xb8. The key is moved as one 16-byte block; the value is copied field by field (16 bytes at +0, a word at +0x10, a
  double at +0x18, a two-byte field at +0x20 and a byte at +0x22). No clone calls: every field is plain data.
* `K = [u64; 2]` (Copy) and `V = { f: bool, a: Option<u64>, b: u64, c: f64, g: Option<u8> }` (derive(Clone) only)
  are layout models: the code fixes widths, offsets and copy order, not the real types, and the owning component is
  not identified. The value's declaration order matters: the
  byte at +0x22 must be declared first. `control.py` rebuilds three changed copies (V also Copy, key as a (u64, u64)
  tuple, f declared last); their sizes are in `offline.log`.
* `census.py` checks every relocation field of each copy: the recursive call, the jemalloc entry points (GOT slots
  0x64df480, 0x64df490, 0x64df4a0), the panic slots (0x64df730, 0x64df830, 0x64df4c0), the drop of the partly cloned
  map (0x2432500 or 0x51bb940, both registered windows), the two assertion strings by content and the node.rs panic
  Locations by content (line/column), plus one other Location by address per copy.
* Callers: 0x2cd8720 has no window yet; it also calls the clones at 0x246b5e0 and 0x2468590 and L1Map drops, so the
  owner is probably foundation state code; the windows are tagged foundation with dependency rust-alloc.
* Codegen units: 4 and 16 give the matching body, 1 gives 1,185 bytes (`sweep.sh` in `offline.log`).

Reproduce
---------

    research/work-items/RE-002-node115-btree-clone-k16v40/build.sh $TMPDIR/bk
    python3 research/work-items/RE-002-node115-btree-clone-k16v40/census.py --write $TMPDIR/bk/a $TMPDIR/bk/b
    python3 research/work-items/RE-002-node115-btree-clone-k16v40/census.py
    research/work-items/RE-002-node115-btree-clone-k16v40/sweep.sh $TMPDIR/sk 1 4 16
    python3 research/work-items/RE-002-node115-btree-clone-k16v40/control.py $TMPDIR/ck

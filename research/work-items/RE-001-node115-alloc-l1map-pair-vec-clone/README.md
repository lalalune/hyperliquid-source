# RE-001 · node 115 · Vec clone of a 104-byte element holding two L1Maps (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x5b41050 is an 812-byte complete .text FDE: `<Vec<E> as Clone>::clone` with 104-byte (0x68) elements (capacity check
  against 0x13b13b13b13b13b, 8-byte alignment). Per element it copies a u64 at +0, clones two L1Maps at +8 and +0x28 and
  copies 32 bytes at +0x48 last. For each map, tag 0x8000000000000000 in the first word selects the tree form (an empty
  tree when the length is 0, otherwise Option::unwrap of the root and a call of the registered clone_subtree 0x521b8a0);
  otherwise the ring is cloned by a call. The two maps call different registered VecDeque<([u8; 20], [u64; 9])> clone
  copies (0x58318f0 for +8, 0x5856030 for +0x28) and the same clone_subtree. Its unwind paths call the registered
  drop_in_place of the map (0x5b29190) and the Vec drop 0x5b10e60.
- owners.tsv.gz: lead sysroot:alloc (library-location).
- probe/src/main.rs: L1Map<K, V> as in RE-010-i3919-exchange-l1map-row-clones (ring or tree, tag in the ring capacity) and
  `EA {n: u64, a: L1Map<[u8; 20], [u64; 9]>, b: L1Map<[u8; 20], V9b>, h: [u8; 32]}`, repr(C), derived Clone, with
  `V9b([u64; 9])` so that the two maps are two types of one layout. `Vec<EA>::clone` has two callers and is address-taken:
  with one caller it is inlined, and without the address it takes (pointer, length) instead of a Vec reference (scratch,
  not in offline.log).
- build.py --build (cargo build --release --locked --offline, thin <O, overflow checks, codegen-units 8, v0 symbols) gives
  an 812-byte body; build.py --register compares it relocation-qualified with exactly one FDE of that length, 0x5b41050:
  1 window, 812 bytes, 759 raw-equal, 64 relocation bytes.
- Relocation destinations (windows.json) resolve to FDE starts that hold registered windows; inside the body each compiled
  symbol reaches one address (test_callee_binding). The probe two clone_subtree instances both reach 0x521b8a0.
- Negative control: --units-control (codegen-units 1) prints what that build gives (offline.log).

## Inference and limits

- E is a layout-equivalent stand-in: the field types, names and the owning first-party type are not identified. repr(C) fixes
  the field order (u64 first); plain rustc layout would move a niche-carrying map to +0.
- The 72-byte row type is taken from the registered VecDeque<([u8; 20], [u64; 9])> clone windows; the node row type is not known.
- Relocation fields are masked in the comparison; their destinations are resolved from the node bytes.

## Reproduce from repository root

```
make fde-index
python3 research/work-items/RE-001-node115-alloc-l1map-pair-vec-clone/build.py --build --register
python3 research/work-items/RE-001-node115-alloc-l1map-pair-vec-clone/build.py --units-control
python3 tools/run_tests.py --only tests/test_alloc_l1map_pair_vec_clone_115.py
```

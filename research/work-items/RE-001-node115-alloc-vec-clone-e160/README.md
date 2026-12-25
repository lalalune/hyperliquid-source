# RE-001 · node 115 · Vec clone of a 0x160-byte element with an out-of-line inner clone (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x5b49aa0 is a 303-byte complete .text FDE: `Vec<E> as Clone>::clone` with 0x160-byte elements (capacity check against
  0x5d1745d1745d17, 16-byte alignment). Per element it reads a u32 at +8 and a u64 at +0 into a stack temporary, calls an
  out-of-line clone (0x5acd160, a large enum clone with a jump table, not registered) for the 0x150 bytes at +0x10, and
  copies the temporary into the buffer with a 0x160-byte memcpy. Its unwind path calls the registered drop_in_place of the
  partial Vec (0x5b0b690) and ends in `panic_in_cleanup`, so the element drop may unwind.
- Direct callers: 0x4fd1bc0 and 0x4fe37e0 (owners.tsv.gz: sysroot:core) and BTreeMap clone_subtree 0x5239be0 (lead
  sysroot:alloc). owners.tsv.gz lists 0x5b49aa0 itself as unknown.
- probe/src/main.rs: `E = (u32, u64, X)` with `X` repr(C) {String, Box<dyn Any>, u64, [u128; 18]} (0x150 bytes, align 16)
  and an `#[inline(never)]` Clone. rustc lays the tuple out as u64 at +0, u32 at +8, X at +0x10, and the tuple clone reads
  the u32 first, as the node does. `Vec<E>::clone` has two callers and is address-taken.
- build.py --build --register (cargo build --release --locked --offline, thin LTO, overflow checks, codegen-units 8, v0
  symbols) gives a 303-byte body that compares relocation-qualified with exactly one FDE of that length, 0x5b49aa0: 1 window,
  303 bytes, 277 raw-equal. It is newly registered in research/byte-windows/rust-alloc-vec-clone-e160.json.
- Negative controls (offline.log): codegen-units 1 gives a 267-byte body; the probe's drop_in_place::<Vec<E>> (194 bytes)
  does NOT match the registered 0x5b0b690: 9 bytes at +0x16 differ (the node calls the drop of the field at +0x10, the probe
  calls the element drop). That window is registered by another packet and is not claimed here.
- Scratch, not in offline.log: a repr(C) struct {u64, u32, X}, a (u64, u32, X) tuple, or an X whose drop cannot unwind give
  296 to 360 bytes (stores after the inner call, or no panic_in_cleanup tail).

## Inference and limits

- E is a layout-equivalent stand-in: the node's field types and the owning type are not identified; only the element size,
  alignment, the 12 bytes copied before the inner call and an unwinding element drop are fixed by the match.
- Relocation fields are masked in the comparison; their destinations are resolved from the node bytes (windows.json).

## Reproduce from repository root

```
make fde-index
python3 research/work-items/RE-001-node115-alloc-vec-clone-e160/build.py --build --register
python3 research/work-items/RE-001-node115-alloc-vec-clone-e160/build.py --units-control --drop-control
python3 tools/run_tests.py --only tests/test_alloc_vec_clone_e160_115.py
```

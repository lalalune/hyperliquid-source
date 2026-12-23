# RE-004 (`#3908`) p02r: the out-of-line array clone helper at 0x5644710

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

`0x5644710` (616 B) was on the assets-p02 part list. What is it, and can it be compiled from Rust?

## Result

It is library code: the instance of `core::array::try_from_trusted_iterator` that `<[Vec<T>; 3] as Clone>::clone`
uses when `T` is a 16-byte `Clone` (not `Copy`) type. The rebuild gives 616 bytes, 581 raw-equal, and no
difference outside the 11 relocation fields. The numbers and every masked operand are in [offline.log](offline.log).
The window is tagged `rust-core`, so it is not first-party credit. It is filed under `exchange` because all five
callers are exchange and dex-registry action handlers (owner table: `component:exchange` and
`component:dex-registry` for the callers, `sysroot:core` for this function).

## Observations from the node

- Arguments: output (`rdi`), slice iterator begin (`rsi`) and end (`rdx`). It asserts `end - begin > 0x30`
  (three 24-byte `Vec`s) with the core message `assertion failed: iter.size_hint().0 >= N` at `0x92a700` and a
  location in `library/core/src`, line 901, column 5.
- For each of the three `Vec`s it allocates `len * 16` bytes with `_rjem_malloc` (GOT `0x64df480`) and copies the
  elements one at a time with `movups` (a per-element `Clone` loop, not a `memcpy`). On an allocation failure it
  calls `alloc::raw_vec::handle_error`. The landing pad drops the partly built array through
  `drop_in_place::<core::array::Guard<Vec<T>>>` at `0x562a3a0`, which is already compared elsewhere and is not
  claimed here.
- Callers: `0x54b1049` and `0x54bd68c` (array at state `+0x4488` and `+0x3918`), `0x54cfe30`, `0x54d5b5a` and
  `0x55f1c3e` (`+0x3918` of their state pointer). Each passes the begin and end of a 0x48-byte field.

## What made it match

These are qualitative results of scratch builds; they are not part of the replay.

- With an element type of `(u64, u64)` (`Copy`) the clone becomes a `memcpy` call (657 B, 111 differing lines in a
  normalized listing). A `#[derive(Clone)]` struct of two `u64`s gives the per-element loop.
- With the system allocator the allocation passes size and alignment to `__rust_alloc`. The node calls
  `_rjem_malloc(size)`, which needs the tikv-jemallocator global allocator.
- A single caller inlines the whole clone. Five `#[inline(never)]` callers keep `try_from_trusted_iterator` out of line.

## Modelling assumptions

All names are invented. `Entry` stands for the node's 16-byte element type; the body fixes only its size, its
alignment and that it is `Clone` but not `Copy`. `State` and the five callers are stand-ins.

## Replay

    python3 research/work-items/RE-004-i3908-p02r-array-clone/census.py --verify --rebuild
    python3 -m unittest -v tests.test_assets_p02_packets_115

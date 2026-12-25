# RE-006 node 115 · L1Map holder clone 0x51f8a10 (partial, unmatched same-extent candidate)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook` (see Ownership). Result:
**partial**. One compiled body has the full FDE extent (334 bytes) and differs in 63 bytes outside relocation
fields; 242 bytes are raw-equal. It is registered as a comparison (label "unmatched same-extent candidate"), not
as a match.

## Observations (from the bytes, see offline.log and records.json)

* 0x51f8a10 is a 334-byte FDE: `fn(out: *mut T, src: &T) -> *mut T` for a 0x80-byte value `T`. It copies
  src+0x00..0x20 and src+0x70..0x80 to the stack first, then clones the 32-byte field at +0x50, then calls
  0x58563d0 (registered as `VecDeque<T>::clone`, 32-byte elements) on +0x30, and only then loads +0x20..0x30.
* The +0x50 field is a two-variant enum with its tag in the niche of the first word: `cmp 0, [src+0x50]; jno`
  selects the variant whose first word is `i64::MIN`. That variant is a B-tree (root +0x58, height +0x60,
  len +0x68): len 0 gives an empty map, otherwise the root is unwrapped (`Option::unwrap` failure through the GOT
  panic slot 0x64df830 with location 0x64a3eb8) and cloned by 0x522a880 (registered as `BTreeMap::clone`
  clone_subtree). The other variant is a `VecDeque` of 24-byte items cloned by 0x584e7a0 (registered as
  `VecDeque<T>::clone`). This is the same Tree/Ring map shape as the dex registry lookup work in this lane.
* The cleanup pad drops the cloned enum (0x51b20b0) when the queue clone unwinds, then calls `_Unwind_Resume`
  (0x63f0a50) and `panic_in_cleanup` (GOT).
* Callers (owner table RE-001, all registered sysroot instances): `BTreeMap` clone_subtree 0x5217650 and
  0x5231510, `Cloned::fold` 0x4fd2ae0, try_fold 0x4fd93e0 and 0x4fdaa50, and 0x4fd19f0, so `T` is stored as a
  map value and in vectors.

## Inferences

* The loads of +0x00 and +0x70 stay above the two clone calls and +0x20 stays below them. LLVM would be free to
  move them if `&T` were `noalias readonly`, so `T` is probably not `Freeze` (it contains a `Cell` or similar),
  and its `Clone` reads the fields in the order +0x00, +0x70, map, queue, +0x20. The harness gets that with a
  `Cell` field and a hand-written `Clone`.
* The enum clone result is assembled in a separate stack slot (the ring clone goes to a temporary and is copied
  over). The harness reproduces that only when the enum sits inside a newtype with a derived `Clone`.

## Ownership

The owner table (RE-001 owners.tsv) gives `lead sysroot:alloc` with rule `library-location`: the inlined
`VecDeque` and `BTreeMap` clone code carries alloc debug locations. The function itself is the `Clone` of a
first-party value type, so it is not upstream code. The type is not identified; the window is attributed to
`orderbook` because the function is on this lane allocation and holds the Tree/Ring map shape used by the
dex-registry work of this lane. The owner may move when the type is named.

## Source and method

[harness/src/main.rs](harness/src/main.rs) has `holder::Holder` (`repr(C)`, fields at the offsets the bytes
show; element types are stand-ins of the right sizes), the `Map(L1Map)` newtype and `clone_holder`. It is built
with cargo (rustc 1.95.0, ThinLTO, 32 codegen units, overflow checks, jemalloc, vendored crates from `src/`,
lockfile without registry packages). [verify.py](verify.py) rebuilds it, compares the body with the FDE,
resolves every relocation that sits at the same offset in the target and records the exact differing offsets;
verification fails if they change. Its negative controls (flipped raw-equal byte, wrong target digest, shifted
start, dropped relocation, wrong callee size, wrong callee, duplicate window) are all rejected in offline.log.

## Differences (offline.log, `--listing`)

1. The node spills src+0x70 after `xor eax,eax; cmp rax,[rsi+0x50]`; the build spills it before.
2. Result stores: the node writes +0x00/+0x10, then the map (+0x60 before +0x50), then the queue, then +0x20,
   then +0x70. The build writes the map first, then +0x00/+0x10, the queue, +0x20 and +0x70.

## Unknowns

* The real type, its field types and whether it is `repr(C)`: the default (`repr(Rust)`) layout of these
  stand-in fields puts the queue at offset 0, so either the real field types differ or the layout is fixed.
* What gives the node store order. Scratch variants (not logged here) of the struct literal order, and reading
  +0x20 into a local before the literal, did not change the store order of the build.

## Replay

```sh
python3 research/work-items/RE-006-node115-l1map-holder-clone-candidate/verify.py --rebuild --self-test --listing
```

`--generate` rewrites bodies.bin and records.json from a fresh build. `--listing` needs capstone.

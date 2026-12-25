# RE-002 #11390: thread result, iterator and chain generics (4 FDEs, 1,381 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly with a local allocator shim. No Cargo.lock, no registry crate.

| Window | Bytes | Function | Dependency | Source, units |
| --- | ---: | --- | --- | --- |
| `0x59d0c90..0x59d0d82` | 242 | `<vec::IntoIter<([u8; 32], Block)> as Drop>::drop` | rust-alloc | into_iter.rs, 4 |
| `0x2b7ee50..0x2b7f05e` | 526 | `<Chain<IntoIter<Row>, IntoIter<Row>>>::fold` under `Vec::extend` | rust-core | chain.rs, 3 |
| `0x565bfc0..0x565c0ba` | 250 | `<std::thread::Packet<Decoded> as Drop>::drop` | rust-std | packet.rs, 3 |
| `0x565c0c0..0x565c22b` | 363 | `<std::thread::Packet<Infallible> as Drop>::drop` | rust-std | packet.rs, 3 |

## Observations

- Each window is a complete `.eh_frame` FDE and equals the compiled function outside 46 relocation fields. Every call
  and GOT destination was read from #115 and is the function the packet names.
- Both `Packet` drops refer to the 62 bytes at `0x92ae48`, "fatal runtime error: thread result panicked on drop,
  aborting\n", which are equal. They then print through `Stderr::write_fmt` and abort. Their two thread-local fields
  are -0x460 and -0x458, the counter and the flag of std's `LOCAL_PANIC_COUNT`.
- The callees `0x59539a0`, `0x2776f90`, `0x57d0b70` and `0x5631740` come out equal in the same builds. They are
  registered elsewhere; this packet does not change them.

## Inferences

- `0x565c0c0` tests only the box pointer: no value and no result share the state 0. That is the layout of a thread
  whose result type is uninhabited, so its closure never returns.
- `0x565bfc0` holds a 0x60-byte result with a capacity niche at +0x48. Its out-of-line drop glue `0x562ed30` is the
  decode slot of the ABCI state decode thread (`node115-fp-abci-state-decode-thread-562ed30`). `Decoded` copies only that layout.
- `Row`, `Block`, `Parent` and `Decoded` are layout stand-ins: only dropped fields are seen. The names are mine.
  `WideHalf` follows [RE-002-node115-p08-half-guard-drop](../RE-002-node115-p08-half-guard-drop/README.md).

## What the build controls show

- The `Packet` drops need the address of `drop_in_place<io::Error>` taken in their own codegen unit. Otherwise LLVM
  passes the error by value and the functions are 12 and 15 bytes short (4 units). `packet.rs` gets the merge with
  small modules that box an `io::Error` and with filler `Arc` types. How #115 came to that merge is not known.
- `0x2b7ee50` needs `-inline-threshold=400`, which inlines the `IntoIter` drops. The default gives 366 bytes. The flag
  is a stand-in for an unknown condition in the real crate, not a claim about its build.
- `0x59d0c90` matches with 4 units and is inlined away with 3.

## Tried and still open

| FDE | Bytes | Identified as | State |
| --- | ---: | --- | --- |
| `0x4e2aa80` | 349 | `core::array::iter` `PartialDrop::partial_drop`, 0x98-byte enum | element drop `0x4e517c0` equal, not inlined here |
| `0x5b6ddf0` | 251 | `Vec::extend_trusted` over `Map<array::IntoIter<_, 1>, _>` | 178 B, iterator copy elided |
| `0x5a8e5b0` | 416 | `Arc<T>::drop_slow`, boxed slice of 0x30-byte slots | 253 B, slot drop not inlined |
| `0x15dc090` | 169 | task stage drop, future or join error | 149 or 180 B |
| `0x2f08cc0` | 252 | JSON rejection drop | 210 or 241 B |
| `0x5641e30` | 352 | rayon `JobResult` drop | 439 or 470 B |

## Reproduce

    p=research/work-items/RE-002-i11390-sysroot-dec25-w1
    python3 -B $p/verify.py --self-test --rebuild
    python3 -m unittest tests/test_sysroot_i11390_dec25_w1_115.py

`--self-test` rejects 32 one-bit changes and one shifted relocation, and checks E8/E9 destinations and FDE extents.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output.
`offline.log` is one run. Bodies are unlinked: destinations are checked, not placed. Unwind tables are not compared.
No gate changes.

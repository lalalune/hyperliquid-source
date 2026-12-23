# RE-002 part vendored-crates-13: rmp write_array_len (two inlining variants) and rmp-serde MaybeUnknownLengthCompound::end

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. Static analysis only:
nothing from the node is executed, no gate is requested. Issue #11389.

## Result

Three complete node functions (FDE extents) compare with compiled bodies of equal size with **0 differing bytes
outside relocation fields** ([census.json](census.json), raw output in [offline.log](offline.log)):

| node | bytes | raw-equal | reloc fields | compiled symbol |
|---|---:|---:|---:|---|
| 0x159a520 (already registered) | 447 | 417 | 8 | rmp-serde 1.3.0 `<MaybeUnknownLengthCompound<W,C> as SerializeSeq>::end` |
| 0x159f130 | 718 | 692 | 7 | rmp 0.8.14 `encode::write_array_len` (Vec::reserve grow path inlined) |
| 0x159f400 | 288 | 274 | 4 | rmp 0.8.14 `encode::write_array_len` (calls do_reserve_and_handle) |

Only 0x159f130 and 0x159f400 (1,006 bytes) are registered by this packet. 0x159a520 is **already registered** on main
by RE-002-node115-thinlto-wave5-census-units (another compiled rebuild); its comparison stays here only as evidence
that its call field binds to the 718-byte write_array_len 0x159f130. The windows are relocation-qualified, not raw-equal: the call fields are filled by the linker.
The node destinations of every PC-relative field (`target_destinations`) agree with the compiled symbols:
`end` calls write_array_len 0x159f130, both write_array_len call `Marker::to_u8` 0x159fc50, and the alloc calls go to
`RawVecInner::finish_grow` 0x14cab60 and `do_reserve_and_handle` 0x14cac50 (all already registered by other packets).
The part list labelled 0x159f130 and 0x159f400 as h2 `PingPong::send_pending_pong`; that label was wrong.

Owner: rmp encoder helpers. 0x159f130 is called by the registered rmp-serde `collect_seq` 0x15994c0
(RE-001-node115-unit-sweep, recipe of RE-002-i3929-l1map-rmp-sequences) and by 0x159a520; 0x159f400 is called twice by
the unregistered serializer 0x1599750. The windows carry
`component: foundation`, `dependency: vendored-crates` like that caller. Which writer type W the two instances have is not established: the harness serializes both into `Vec<u8>` and into its fallible `FW(Vec<u8>)` writer, and the post-LTO objects carry only
hashed names.

## Source and build

`harness/` is a copy of the committed harness of RE-002-i3929-l1map-rmp-sequences with one addition,
`ring_c::layouts`: `Vec::reserve` on `Vec<u64>`, `Vec<u32>`, `Vec<u16>` and `Vec<[u8; 3]>` in the crate whose unit holds the
write_array_len instances. [build.sh](build.sh) builds it with rustc 1.95.0, opt-level 3, thin LTO and 2 codegen units for
the harness crates (wrapper `units.sh` of RE-001-node115-unit-sweep).

Finding (observation from the two builds in offline.log): without `layouts`, rustc specializes
`do_reserve_and_handle` for the byte layout and the write_array_len bodies lose the `mov ecx,1; mov r8d,1` layout
arguments (685 instead of 718 bytes; 0x159f400 has no equal-size body). With other layouts reserved in the same unit,
the layout arguments stay and all three bodies match. The same effect is noted for serde_json shapes in other packets.
A sweep of the unchanged harness at 1, 2, 4, 6, 8 and 16 units gave no matching body (best for 0x159f400: a 291-byte
body with an extra `mov rax,r14`); that sweep was a scratch run and is not part of offline.log.

## Reproduce

```
bash research/work-items/RE-002-node115-part-vendored-crates-13-rmp-array-len/build.sh work/rmp-al
python3 research/work-items/RE-002-node115-part-vendored-crates-13-rmp-array-len/census.py work/rmp-al/target/release/deps
python3 research/work-items/RE-002-node115-part-vendored-crates-13-rmp-array-len/census.py
```

The last command checks the committed bodies against the node only. `scan.py DEPS targets.txt` prints the best
compiled body per target extent (equal bytes outside relocation fields / comparable bytes).

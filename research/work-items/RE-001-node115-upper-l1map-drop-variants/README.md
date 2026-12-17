# RE-001: node 115 drop glue of L1Map-shaped enums, upper half of `.text`

- Component ID: foundation, dependency `rust-core` (generic `core::ptr::drop_in_place` glue for an enum of `VecDeque<(K, V)>` and `BTreeMap<K, V>`)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: #3929 (denominator growth, upper half of `.text`, at or above 0x3c04e80)
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 130 windows, 5,343 bytes, in the shard `research/byte-windows/foundation-upper-l1map-drop-variants.json` (ids `node115-upper-l1mapdrop-*`). None overlaps another registered window (`overlaps.py` prints nothing). See "Shard restore" below: the first registration had 222 windows / 9,131 bytes.

## Question

The registered window `node115-fp-i3926-consensus-w1-2777090` (39 bytes) is `drop_in_place::<L1Map<[u8; 16], [u8; 16]>>`, where `L1Map` is `enum { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }`. The `Large` variant sits in the deque capacity niche (word 0 = 2^63), so the glue is: `neg` on word 0; on overflow tail-call the BTreeMap drop at offset 8; otherwise, if the capacity is nonzero, tail-call `_rjem_sdallocx(ptr, cap * row_size, 0)` through the GOT. Many unregistered complete FDEs in the upper half of `.text` have this instruction sequence with other row-size computations (`shl 4`, `shl 5`, `imul 0x38`, `lea` chains) and other tail-call destinations. Earlier masked-twin packets (upper-twins-4/5/6) had registered some of them from a sibling source and retired them under rule (h), because the BTreeMap-drop callees differ. Does rustc 1.95.0 reproduce each of them from its own compiled body?

## Method

`harness/` is a project-authored crate (MIT) with `tikv-jemallocator =0.6.0` as the global allocator (release, opt-level 3, overflow checks, ThinLTO, `-C save-temps`). `build.py --generate` writes `harness/bin/src/main.rs`: for every row size n in 1..=128 it takes function pointers to `drop_in_place::<L1Map<[u8; n/2], [u8; n - n/2]>>` and to `drop_in_place::<BTreeMap<[u8; n/2], [u8; n - n/2]>>`. The second pointer gives the BTreeMap drop a second user, so it stays an out-of-line tail call, as in the node, where many types share it. (An earlier uncommitted probe without the second pointer had the BTreeMap drop inlined into the enum glue; that build is not part of this evidence.)

`build.py --build` compiles the harness twice, with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` (the profile of the canonical harness `RE-008-i3926-core-logic-wave1/consensus_harness`) and with `=1`. Each layout comes out in two block placements: the Small-path-first order of the node and canonical window, and a `jo`-first order. It extracts all 256 distinct bodies and their relocation records from the post-LTO objects into `bodies.bin` and `bodies.json`. Two builds into fresh target directories produced the same `bodies.bin` SHA-256 (`offline.log`).

`build.py --match` (or `--register`) first requires exactly one compiled body to reproduce the canonical window 0x2777090 (relocation-qualified). That body is row size 32, codegen-units 16. It takes the `_rjem_sdallocx` GOT binding from that window. It then compares every unregistered complete `.text` FDE starting at or above the `.text` midpoint 0x3c04e80 with each compiled body of the same length (`tools/byte_progress.compare`). A window is accepted only if:

1. exactly one compiled body is relocation-qualified against it: every byte outside the two recorded four-byte relocation fields is equal;
2. the `_rjem_sdallocx` GOT field resolves to the slot of the canonical window;
3. the BTreeMap tail-call field resolves to a `.text` FDE start.

## Result

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Compiled bodies (row sizes 1 to 128, two codegen-units profiles) | 256 |
| Accepted windows (body from codegen-units 16 / 1) | 222 (208 / 14) |
| Bytes compared | 9,131 |
| Raw-equal bytes | 7,516 (every other byte is in one of the 444 relocation fields) |
| Row sizes with at least one window | 15 (12, 16, 20, 21, 22, 24, 32, 33, 48, 56, 62, 64, 72, 96, 112) |
| GOT fields equal to the canonical `_rjem_sdallocx` slot | 222 |
| BTreeMap tail-call fields | 222, to 37 distinct FDE starts |
| Tail-call destinations that are registered windows labelled as BTreeMap drop glue | 222 (`<BTreeMap as Drop>::drop` or `drop_in_place::<BTreeMap<..>>`, sysroot packets) |
| Candidates rejected on a destination check | 0 |

## Shard restore (2026-12-17)

The first registration (222 windows, 9,131 bytes) used the shard file `research/byte-windows/foundation-l1map-drop-variants.json` and the id prefix `node115-l1mapdrop-variant-`. Commit 9a64b87d36 (packet `RE-001-node115-foundation-l1map-drop-variants`) wrote its own windows to the same shard file with the same id prefix, which removed all 222 windows of this packet from the registry. `build.py` now uses its own shard `foundation-upper-l1map-drop-variants.json` and prefix `node115-upper-l1mapdrop-`. Rerunning `--match --register` with the same committed bodies re-registers 130 windows (5,343 bytes, 4,417 raw-equal, 12 row sizes, 23 distinct BTreeMap-drop tail-call destinations, all registered as BTreeMap drop glue). The other 92 starts were registered by other packets while they were absent from the registry (49 by `RE-001-i3906-foundation-l1map-drops-wave1`, 43 by `RE-002-node115-elf-rmp-message-readers`). They stay with those packets. The census and commands are in `offline.log`. The table in Result describes the first run. The current `windows.json` summary holds the restored numbers.

## Inferences

- Each window is the drop glue of a two-variant enum whose first variant is a `VecDeque` (or `Vec`) of drop-free rows of the recorded size, and whose second variant is a `BTreeMap` stored in the capacity niche. The generated code is the same for a `Vec` and a `VecDeque` of drop-free rows, so the bytes alone do not separate those. The node first-party `L1Map` (`base/src/l1_map`) has this shape. The harness type is a layout-equivalent representative, not the original `K` and `V`.
- Every tail call goes to a function that another packet registered as BTreeMap drop glue. This supports the BTreeMap reading of the second variant. Those callee windows are themselves layout-equivalent representatives, so the exact `K` and `V` stay open.

## Unknowns and limitations

- The original `K` and `V` types, and whether every window is `L1Map` rather than another enum with the same layout, are not established. The relocation fields count as relocation-qualified bytes only. No window is raw-equal.
- Caller-based ownership is not established. The windows are attributed to foundation (owner of `L1Map`) with the public `rust-core` dependency tag. A matching generic library leaf is not foundation completion.
- The lower half of `.text` has about 200 more FDEs of this shape. They are outside this lane and were not compared here.
- No gate is requested. The foundation `identity` gate stays false.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py --generate --build --match
python3 -m unittest tests/test_upper_l1map_drop_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock`. Build output goes to `work/l1mapdrop-target-cgu16` and `-cgu1` (`L1MAPDROP_TARGET` overrides the prefix). The test needs only the committed files and the target.

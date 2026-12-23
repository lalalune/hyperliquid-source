# RE-008-i3928: byte-identity attempt on the #115 retired-signer writer 0x3c36ba0 (negative result)

- Component ID: `staking` (issue #3928). The identity gate stays false. No window is registered.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
  The node was read as data and never run.
- Source commit / reference commit: rebased on origin/main `a89fcd523d`. The builds use
  `src/node115-base/src/l1_map.rs` at SHA-256 `92e1b4a9...ac1e2` (the version from `59acb350b5`).
- Claim status: observation. The packet records 26 rebuilt variants and their measured shapes. Why the
  remaining stack layout differs is not known.
- Scope: one time-boxed attempt (about 45 minutes of build work) to rebuild `0x3c36ba0..0x3c374dd` byte for
  byte. That is 2,365 B, a complete FDE, called from the lifecycle body `0x3c3d480`. Its behaviour already
  runs on target bytes in [RE-008-i3928-register-validator-emulation-115](../RE-008-i3928-register-validator-emulation-115/README.md)
  (394/460 instructions executed), and its semantics are in
  [RE-010-node115-validator-unregister-source](../RE-010-node115-validator-unregister-source/README.md). Out
  of scope: the callees and the LSDA.

## Evidence (target, checked by `verify.py --static` from the pinned bytes)

- FDE `0x3c36ba0..0x3c374dd`: 460 instructions, `sub rsp, 0xf8` at `+0x0a`.
- Direct calls, in order: `0x370bed0` (BTreeSet vacant insert), `0x3db04c0` (Vec from a tree iterator) and
  `0x3904f30` (dying iterator next), both on the demotion path, `0x455a9e0` (ring binary search),
  `0x3883600` (BTreeMap from the ring) on the promotion path, `0x4548f00` (VecDeque insert), `0x3904f30`,
  `0x370d5e0` (BTreeMap vacant insert_entry), and `_Unwind_Resume` twice. GOT calls: `0x64df9f0` (Once::call
  for the LazyLock at `0x64f01c0`, state `0x64f01d8`), `0x64df4a0` (sdallocx), `0x64df770` (expect_failed).
  `memcmp` is loaded from `0x64dfb50` and called through `rbp` twice, once per inlined tree search.
- There is one expect site at `0x3c37474`: string `0x7c624d` "Out of bounds access" (20 B) and Location
  `0x647dc88`. Both bounds checks, the occupied-ring overwrite at `0x3c37219` and the post-insert check at
  `0x3c37460`, branch to it.
- Fields: history L1Map at `+0x48`, with 80-byte ring rows and tree len `+0x37a`. Set at `+0x180`, with
  20-byte keys and node len `+0xe6`. Owner L1Map at `+0x1e8`, with 56-byte ring rows, tree keys at `+0x168`
  and len `+0x246`.
- Controls: flipping one bit of the frame immediate (`0x3c36bad`) or of the Location displacement
  (`0x3c3747e`) makes the static check fail.

## Rebuild and comparison

The probe is [probe.rs](probe.rs) (independently authored, MIT). Its last-key closure produces an
`Option<&u64>` from either representation, then `copied().unwrap_or(0)`. After that it forces a stand-in
LazyLock, inserts the signer into the set, and calls `L1Map::insert(signer, (last, validator))`.
[verify.py](verify.py) applies source edits to the probe and to the repository `l1_map.rs`, then builds each
variant with the flags of the earlier drain packets: rustc 1.95.0 `59807616e`, `--edition=2024
--crate-type=cdylib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin`, with tikv-jemallocator
0.6.0 from the wave 2 lock, offline. It then measures the `retire_signer` symbol against the target. Results
are in [variants.json](variants.json). `c3` is built twice and gives equal bytes. The probe's own two
behaviour tests pass under `rustc --test`.

| Variant (base edit / probe edit) | Size | Frame | Expect sites | Instructions matching (of 460) | Bytes equal or in a relocation field |
| --- | ---: | ---: | ---: | ---: | ---: |
| a1 repository `l1_map.rs` | 824 | `0x98` | 0 | 109 | 280 |
| b3 `#[inline]` on `insert` and `entry` | 2,272 | `0xf8` | 2 | 344 | 674 |
| c2 b3 with the `#[inline(always)]` attributes removed | 2,377 | `0x118` | 2 | 407 | 679 |
| c3 c2 with one shared `slot_mut` expect for `get_mut`/`into_mut` | 2,352 | `0x118` | 1 | 407 | 672 |
| d1..d4, d6, d7, e1, e2 (c3 with by-value args, copy order, owner struct, 8/256 CGUs) | 2,352 | `0x118` | 1 | 407 | 672 |
| b5, b6, b7, d5 (entry API forms) | 2,073..2,378 | `0xd8`..`0x108` | 0..2 | 275..300 | 465..631 |
| e3, e4 (one CGU: everything inlined) | 12,626..12,786 | `0x238` | 1..2 | 136..137 | 535..546 |
| **#115 `0x3c36ba0`** | **2,365** | **`0xf8`** | **1** | **460** | |

What the variants show:

1. With the repository `l1_map.rs`, `L1Map::insert` is not inlined (a0, a1, 824..856 B). #115 inlines
   `insert` and `entry`, including demotion, the ring search, promotion, both tree searches and both vacant
   inserts. The probe reproduces that only with `#[inline]` on both functions (b2..b4).
2. The target's merged option pointer in the last-key path (`add rax, rcx; jne`) comes from producing an
   `Option<&u64>` in both arms and dereferencing once (p1). Dereferencing in each arm (p0) adds a load.
3. Register allocation becomes the target's (r12 for the set root, r13 for the height, r15 for the search
   index, rbp for memcmp) only when the `#[inline(always)]` attributes on `into_mut`, `insert` and
   `insert_entry` are removed (c2..c4). With those attributes the MIR inliner moves those bodies into the
   caller's codegen unit.
4. #115 has one expect site. c2 has two, with different string and Location constants from two codegen
   units. The site count becomes 1 when the occupied and vacant paths share one expect expression (c3, c4).
   Inference: in #115, `OccupiedEntry::get_mut` and `into_mut` reach the same expect call site.
5. The remaining 53 instructions differ mainly in `rsp` displacements. The best frame is `0x118` against
   the target's `0xf8`. The target reuses `rsp+0x90` for the set-insert result, the demotion iterator, the
   ring-insert row and the tree-insert result, and `rsp+0x68` for the promotion output and the vacant value.
   In the best variants these temporaries take separate slots, for example the set-insert result at `0xb0`
   and the demotion iterator at `0xd8`, so the frame is 0x20 bytes larger.
   The target also has one extra loop-alignment `nop` (instruction 154), which depends on code offsets.

## Results and limitations

- 26/26 variants built and none matches. The best is 407/460 instructions in sequence (c2, c3). The best
  byte count is 679 of 2,365 B equal or inside a relocation field (c2). No window is registered and no gate
  changed.
- Unknown: the source form or payload type that lets LLVM stack colouring merge the demotion iterator with
  the insert temporaries. Candidates not tried: a history value type with drop glue, a non-`Copy` owner
  value, and an `L1Map::insert` body that uses `entry().insert_entry()` instead of `Entry::insert`.
- This packet changes no reconstruction. It records that the #115 L1Map instance needs `#[inline]` on
  `insert`/`entry`, no `#[inline(always)]` on the entry accessors, and one shared expect site. The
  repository `l1_map.rs` is unchanged because the other packets that build it depend on its exact bytes.

## Reproduce

```sh
p=research/work-items/RE-008-i3928-retire-signer-identity-attempt
python3 -B $p/verify.py            # rebuilds 26 variants (a few minutes) and compares with variants.json
python3 -B $p/verify.py --static   # target facts, corruption controls and input digests only, no rustc
(cd $p && sha256sum -c MANIFEST.sha256)
```

The output of both runs is in [offline.log](offline.log).

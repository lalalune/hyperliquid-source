# RE-001 #11390 p03 · `<&alloy_primitives::Address as Debug>::fmt` (three copies)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate code
(`dependency: vendored-crates`, `vendored-crates:alloy-primitives`), not first-party credit.

## Result

Three 13-byte functions on the rust-core-p03 list equal one compiled body outside its one relocation field
(packet.py --verify, [offline.log](offline.log)):

| Address | Bytes | Raw-equal |
| --- | ---: | ---: |
| 0x26a0fd0..0x26a0fdd | 13 | 9 |
| 0x4529c60..0x4529c6d | 13 | 9 |
| 0x5bd97f0..0x5bd97fd | 13 | 9 |

Body: `mov rdi,[rdi]; mov edx,1; jmp FixedBytes<20>::fmt_hex::<false>`. It is the generic core `<&T as Debug>::fmt`
with `T = alloy_primitives::Address` and alloy-primitives 1.6.1 `Address as Debug` (`self.fmt_hex::<false>(f, true)`)
inlined. The rel32 field resolves to 0x144fb50, which the rebuilt `fmt_hex` equals ("function equal"; that window
is already registered by RE-002-i3929-p01-alloy-primitives-bloom-hex). Not registered by this packet: while it waited to land, other compiled packets registered all three extents
(0x26a0fd0 by RE-001-node115-alloy20-debug, 0x4529c60 and 0x5bd97f0 by RE-001-i3929-shared-format-width), so
`plan.json` marks them `registered_elsewhere` and the packet stays as evidence only. Earlier text said none was registered before
(`packet.py --register` asserts it; `overlaps.py` reports 0 overlaps).

## Observations in #115 (observe.py)

- 0x26a0fd0 is in data slot 0x644f1c8, 0x4529c60 in data slot 0x6478720 (vtable `fmt` entries). 0x5bd97f0 has no
  RELATIVE data slot and no rel32 call or jump site.
- The only rel32 references to 0x144fb50 are these three stubs and `Address as Debug` 0x1450870.

## Inference and unknowns

- The three copies are separate instances in different crates (CGUs); which first-party types hold the `&Address`
  fields is not established here. 0x5bd97f0 could equally be `<&FixedBytes<20> as Debug>` or another wrapper that
  compiles to the same bytes; the code is the same and so is the callee.
- The component is `foundation` like the neighbouring registered vendored-crates windows; the code is alloy-primitives.

## Harness

`harness/` is a binary crate on alloy-primitives 1.6.1 (features `serde, asm-keccak`, as in RE-002), tikv-jemallocator
0.6.0, thin LTO, 16 codegen units. `addr_ref_dyn_debug(&&Address)` formats through a `&dyn Debug` of `&Address`, which
keeps `<&Address as Debug>::fmt` out of line as a vtable entry. The lock is the RE-002 lock, pruned to these dependencies.
The crate name is short on purpose: a long name made -Csave-temps truncate the dependency file names, so packet.py did
not find the post-LTO alloy objects.

## Reproduce

```
p=research/work-items/RE-001-i11390-p03-alloy-address-ref-debug
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py --packet $p --verify
sh $p/rebuild.sh NEW_DIRECTORY      (needs rustc 1.95.0 and the locked crates; vendors them, builds, verifies)
python3 -B $p/observe.py
```

# RE-002 #11387 #11388 #3929 · REVM 41 dispatch and context in one link

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base af2f3f58c4. Can a single compiler invocation for the final binary
retain the two dispatch tables, both secp callers and five context matches?
All coordinates are ELF virtual addresses with exclusive ends.

## Observations

The hint-15 probe qualifies **65 of 66** complete FDEs in one build.
One body is raw-equal (0x633a380), 64 qualify after relocation checks and
one has unequal length. The 65 positives have 40,183/42,431 raw-equal bytes,
39,655/39,655 fixed bytes and 694 four-byte fields. The linked create
comparison replaces its negative object once. No operand was filled.

* The initializer at 0x5c18c60 selects 23 wrappers via 56-byte descriptors
  starting at 0x64c04c8. Both 19-entry switches agree. The LEAs at
  0x5bee2b9 and 0x5bee519 select the 18-slot provider at 0x64bff60.
  All 42 bodies qualify, including 0x5beb600. Table slots +72 and +96
  select 0x5bed5e0 and 0x5bed640, already counted in those 42.
* The [secp comparison](../RE-002-revm-secp-features/README.md) adds
  19 distinct functions. The caller at 0x5c1e640, both Once methods,
  the five checked native creation references and the two callbacks still
  agree. At 0x5c1eae0..0x5c1edda fields +31, +213 and +591 select
  0x5c168b0, 0x5c386f0 and 0x5c3be70. The 1,180-byte signature parser
  and 373-byte encoded point decoder qualify. The third body has 1,658
  bytes against 1,278. The matching base-17 object has a to_affine
  reference at +846. Hint-15 instead has invert_unchecked at +817 and
  fe_mul at +978. This suggests a different inlining decision.
* All five [context comparisons](../RE-002-revm-context-features/README.md)
  qualify together. Direct calls at 0x4320bbf and 0x29a1fb4 select
  0x3879d20 and 0x2668560. Four direct calls select 0x299c4f0. Opcode
  0x51 in both tables at 0x6441210 and 0x6441f00 selects 0x2997410.
  Opcode 0x47 of the second selects 0x2990e40. The first selects
  0x2990f10, excluded. Multiple compiler instances count once per VA.
  Earlier separate probes needed a second harness to reproduce 0x2668560.

## Compiler controls

[Raw results](offline.log) and [records](records.json) retain both
extents, hashes, relocation offsets, targets for qualified comparisons,
the two cleanup paths and offsets into each corresponding unmodified
.bin file. Each row repeats the final ThinLTO pass. The three downstream
P-256 calls are followed only if the caller qualifies.

| Probe | ruint | REVM precompile units | ECDSA hint | 0x5c1eae0 bytes | Qualified | Misses |
|---|---|---:|---|---:|---:|---|
| base-15 | 1.18.0 | 15 | absent | 565 | 62/63 | 0x5c1eae0 |
| base-17 | 1.18.0 | 17 | absent | 762 | 63/66 | 0x5c1b980, 0x5c1c5d0, 0x5c1d370 |
| hint-15 | 1.18.0 | 15 | present | 762 | 65/66 | 0x5c3be70 |
| late-15 | 1.21.1 | 15 | absent | 733 | 61/63 | 0x5c1eae0, 0x3879d20 |
| latehint-15 | 1.21.1 | 15 | present | 873 | 61/63 | 0x5c1eae0, 0x3879d20 |

Each 15-unit pair uses identical paths, lock and features. The only source
change in the pair adds #[inline] on the default VerifyPrimitive method
in ecdsa 0.16.9. Both pairs preserve all 42 root body hashes. At 1.18.0
the 565-byte caller calls the trait method at field +407. With the hint
the free function replaces it. At 1.21.1 both objects call primeorder's
FromEncodedPoint directly in place of VerifyingKey::from_encoded_point.

At 0x3879d20..0x387a442 the node and 1.18.0 have CMP at +685, LOCK DEC
at +695 and fields +708/+728 for drop_slow and sdallocx, resolving to
0x457c350 and 0x635de30. The 1.21.1 candidate has MOV at +685, NEG at
+688 and the opposite call order at +704/+728. Of four 1,826-byte
candidates the closest still has 36 fixed differences, +686 through
+725 excluding +704..+707. The later lock also gains optional ark 0.6
packages. This distinguishes two builds. It does not uniquely identify
ruint, imply a change in cleanup semantics or establish a private ECDSA
patch. The 17-unit control reproduces the P-256 chain without the hint.

## Reproduce

From repository root on Linux x86-64 with cached crates and fresh
work/i24joint, use the [locked probe](probe.lock) and [script](build.sh).
The starting harness is RE-002-i3929-revm-alloy-ruint-tls-census.
The script borrows DummyDb, uses alloy-primitives 1.6.1 with rand, three
REVM optional checks, portable blst, asm-keccak, keccak-asm 0.1.6,
bytes 1.11.1 and zeroize 1.8.2. REVM 41 uses the same removal of the
secp256k1 rand request as the earlier manifest probe. The local public
sources report revm-precompile 6effb301cd836dcaf4848b7ebdb71093c6067bef
and ecdsa abd0175f3ae2dc4b118fa914e94c1fc4b0182ba9. No crate source is
redistributed. Release opt-level 3, checked overflow, ThinLTO, save-temps,
five jobs. Only builds and static readers run.

```sh
p=research/work-items/RE-002-revm-41-dispatch
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cc --version | head -1
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0], elftools.__version__, capstone.__version__)'
sha256sum -c "$p/inputs.sha256"
python3 "$p/dispatch.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write on dispatch.py only to regenerate the records and bodies.
The masks are PC32, PLT32, GOTPCREL, two relaxed REX_GOTPCRELX fields
in the linked create comparison and four checked TPOFF32 displacements
of -1400 in load_accounts. The node's unwinding metadata supplies the
bounds. Object CFI agrees after trailing zero padding and 684 LSDA bytes
agree in hint-15. Linked create and the two assembly comparisons check
text only. Positive bodies reject a one-byte shift and a low-bit flip.
These selected calls leave transitive helpers, data, full unwind and
layout unresolved. No registry or gate change. Next isolate the
to_affine call in the 15-unit partition while preserving the context
and root bodies.

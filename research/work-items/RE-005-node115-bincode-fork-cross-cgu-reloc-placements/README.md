# RE-005 · Relocation placement for the cross-CGU bincode-fork codecs

- Component: `serialization` (no open issue; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: where does each masked reference in the cross-CGU scalar and
  fixed-array codecs lead, and are the bodies raw-equal once linked?
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3,
  overflow checks. No crates.io dependency. The target is parsed, never executed.

## Result

| | Before | After |
| --- | ---: | ---: |
| Masked windows in scope | 25 | 1 |
| Raw-equal windows in scope | 0 | 24 |
| New windows, all raw-equal | | 4 (385 B) |
| Relocations placed | 0 | 73 of 76 |

The 29 bodies total 5,057 B; 28 of them (4,764 B) equal the target with no
mask. All 25 earlier source bodies are reproduced byte for byte by the harness.

The new windows are `<u8 as Decode>::decode` at 0x232b1b0, 0x4e04fc0 and
0x5b56950 (89 B each, no relocations) and the 20-byte array writer for an owned
vector at 0x2787fd0 (118 B). The function at 0x232b1b0 was described earlier as a
[gated byte consume](../RE-001-node115-gated-byte-consume/README.md).

## Observation: one discriminant helper per integer type

`.got` has three slots for the 14-byte function 0x5822700. Each directly follows
the slot of one slow decoder:

| Slow decoder | Slot | Following slot |
| --- | --- | --- |
| u32, 0x5822490 | 0x64e7f70 | 0x64e7f78 |
| u64, 0x58225c0 | 0x64e6c38 | 0x64e6c40 |
| usize, 0x5822710 | 0x64e7f80 | 0x64e7f88 |

The decoders at 0x2cd79c0, 0x2cd7ac0 and 0x2cd7bb0 each use their own slot. Those
at 0x5821150..0x582284c all use 0x64e7f78.

Inference: the helper is generic over the decoded type. The earlier harness had a
single non-generic function, which cannot produce three symbols. With
`invalid_varint_discriminant<T>` rustc emits three identical bodies and LLVM
redirects every use in the defining object to one of them. The bodies do not
change. This is a compiler reproduction, not recovery of the original spelling.

## How destinations are chosen

[rebuild.py](rebuild.py) first reduces compiler output to [facts.json](facts.json),
then resolves every destination, then compares. Windows already credited to
serialization are excluded as evidence ([inputs.json](inputs.json)).

| Fields | Basis |
| ---: | --- |
| 11 | `do_reserve_and_handle`: of 35 registered copies, the one used by the 16 nearest outside call sites |
| 11 | Merged discriminant slot, read from the anchor described below |
| 9 | Jump table: the only `.rodata` table whose cells decode to the compiled labels |
| 8 | `Location` write.rs:78:9: of six equal records, the one inside the block used by the 16 nearest outside functions |
| 8 | Pinned [external slot](../RE-002-node115-thinlto-external-slots-link/) for the add-overflow panic |
| 8 | `varint_encode_u64` twins, selected by writer type |
| 7 | Per-type discriminant slot, from the table above |
| 6 | Only GOT slot of the only full-body match of a slow decoder |
| 4 | Only full-body match of the 155-byte `varint_encode_u64` |
| 1 | Only `memcpy` GLOB_DAT slot |

The twins 0x5822850 and 0x5822b90 have equal bodies. Outside functions that call
the `SizeWriter` u32 encoder also call 0x5822b90 in 14 cases and 0x5822850 in
none. For `&mut SizeWriter` the counts are 0 and 2.

## Limits

- **Anchor.** Which of the three merged symbols survives depends on symbol order
  and was not derived. It is read from 0x5822490 and applied to five other windows.
  0x5822490 therefore keeps its three masked fields and its earlier registration.
  The 11 fields that use the anchor rest on one observed choice among three slots.
- **Location text.** The path, line and column of the `write.rs` record were read
  from the target, and the harness file is laid out to produce them. Blank lines
  pad it to line 78. This says nothing about the original file's other contents.
- The `do_reserve_and_handle` compiled here (127 B) differs from the target's
  142-byte form. The callee is identified by symbol and by its registered
  rust-alloc rebuild, not by this harness.
- `lea` references are found by opcode pattern, so a data-like byte run could in
  principle contribute a false block marker.
- The dedicated CGU, the two `[u64; 4]` readers
  ([limbs packet](../RE-008-node115-consensus-signature-limbs/README.md)) and
  0x5821f30 are outside this packet. The component identity gate stays false.

## Controls

All rejected: 73 fields shifted by 8, 40 alternative `Location` copies, 36 swapped
discriminant slots, 16 swapped writer twins and 29 single-bit body changes.

## Reproduce

```sh
p=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements
python3 -B $p/rebuild.py --check      # committed bodies, no compiler
python3 -B $p/rebuild.py --rebuild    # recompile and require identical outputs
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_cross_cgu_reloc_placements_115
```

Next question: the same placement for the dedicated CGU at 0x1607c70..0x1609aaa.

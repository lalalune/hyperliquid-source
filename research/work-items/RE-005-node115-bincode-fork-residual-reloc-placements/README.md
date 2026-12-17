# RE-005 · Relocation placement for 13 residual serialization bodies

- Component: `serialization` (no open issue; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: can the last masked serialization windows be linked from evidence
  outside the bodies themselves?
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks.
  The target is parsed, never executed.

## Result

| Bodies | Bytes | Relocations | Compiled by |
| --- | ---: | ---: | --- |
| `[u64; 4]` decoders 0x2cd7d90, 0x5821540 | 1,019 | 16 | [signature limbs](../RE-008-node115-consensus-signature-limbs/README.md) |
| Ten `Visitor::expecting` bodies | 250 | 10 | [byte census](../RE-001-node115-first-party-byte-census/README.md) |
| Compact u32 writer 0x5821f30 | 422 | 5 | [signing bindings](../RE-008-node115-consensus-signing-bindings/README.md) |

All 13 bodies (1,691 B) equal the target with no mask, and all 31 relocations
are placed. No function was added; these windows were already registered with masks.

## How destinations are chosen

[rebuild.py](rebuild.py) takes compiled bodies and relocation records from the
earlier packets, but not the target addresses they list.

| Reference | Basis |
| --- | --- |
| `unwrap` Location, `de/impls.rs:499:20` | Line and column of `result.unwrap()` in public MIT bincode 2.0.1; copy chosen by the `.data.rel.ro` block the nearest outside functions use |
| Refund Location, `de/decoder.rs:93:13` | Line and column of `self.bytes_read -= n` in the same source; copy next to the `unwrap` record, since both are constants of one object file |
| u64 decoder | Full-body match, two copies; their outside call sites form two disjoint ranges and each caller lies in one |
| Panic slots | Pinned [external slots](../RE-002-node115-thinlto-external-slots-link/) |
| Type names, six bodies | The literal has a single copy in `.rodata` |
| Type names, 0x29b0550 and 0x29b05d0 | Two copies; one is in the block used by the 16 nearest outside bodies of the same shape |
| Type names, 0x50d9500 and 0x50d93a0 | The other copy, which no outside code or pointer uses |
| `do_reserve_and_handle` | Copy called by the 16 nearest outside call sites |

A test overwrites all 31 measured fields and gets the same destinations.

## Relation to the parallel packet

[RE-005-node115-serialization-relocations-raw-equal](../RE-005-node115-serialization-relocations-raw-equal/README.md)
placed the same windows independently and agrees on every byte. Where a target has
several copies, its `specs.json` states which one to use. This packet derives that choice.

## Limits

- 0x5822490 stays masked. The slot it uses was observed in the body itself; see
  [the cross-CGU packet](../RE-005-node115-bincode-fork-cross-cgu-reloc-placements/README.md).
- The remaining-copy rule assumes each thunk with the same text was found. A
  full scan finds no other user of either copy.
- `limbs.rs` reproduces the bytes, not the original spelling. The Location lines
  come from public source, not from that file.
- The component identity gate stays false: caller-crate codecs, unwind records
  and the function denominator are open.

## Controls

All rejected: 31 fields shifted by 8, 234 substitutions of another copy or
literal, 4 swapped panic slots, 13 single-bit body changes and 8 wrong line numbers.

## Reproduce

```sh
p=research/work-items/RE-005-node115-bincode-fork-residual-reloc-placements
python3 -B $p/rebuild.py --check      # committed compiler output
python3 -B $p/rebuild.py --rebuild    # recompiles the decoders, re-reads the public source
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_residual_reloc_placements_115
```

`--rebuild` needs the bincode 2.0.1 crate in the cargo cache. It does not recompile
the ten name bodies or the writer; their own packets do.

Next question: which caller-crate codecs among the 89 composites belong to
serialization, so that a complete function denominator can be stated?

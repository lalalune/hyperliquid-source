# RE-005 · Unwind records and exception tables of 25 container codecs

- Component: `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: do the container decoders and `encode_to_vec` wrappers match beyond their code
  bytes, in call frame records and landing pads?
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, ThinLTO, overflow
  checks, tikv-jemallocator 0.6.0. The target is parsed, never executed.

## Result

| Check per window | Equal |
| --- | ---: |
| FDE address range | 25/25 |
| Call frame program, byte for byte | 25/25 |
| `zPLR` CIE, byte for byte outside the personality pointer | 25/25 |
| Personality pointer leads to the Rust personality slot 0x64efa28 | 25/25 |
| `.gcc_except_table` record, byte for byte | 25/25 |
| `.eh_frame_hdr` entry points at the FDE | 25/25 |

25 windows, 14,257 code bytes, 1,483 program bytes, 808 exception-table bytes. No code window
is added; these are the bodies of the
[vec and encode](../RE-005-node115-bincode-fork-vec-encode-reloc-placements/README.md) and
[owned-element](../RE-005-node115-bincode-fork-owned-element-decoders/README.md) packets.

## Equal code did not mean an equal function

In the builds that first matched these bodies, 11 of the 25 exception tables were wrong.

| Windows | Difference in the first build |
| --- | --- |
| Nine `Vec<T>` decoders, 0x232be90 to 0x232d520, and 0x232c140 | The leading call-site row was missing |
| 0x58253f0 | First row started at the wrong call; two landing pads were swapped |

LLVM omits a call-site row when it knows the calls in it cannot unwind, which it can tell for a
callee in the same codegen unit. The tables therefore show how the code was divided:

- The 0x232c000 group was compiled in a unit that did not contain its u64 decoder 0x2cd7ac0.
- The 0x5825000 group shares a unit with its u64 decoder 0x5821250.
- 0x58253f0 was compiled apart from its element decoder and in the same unit as its callers.
- 0x232c140 and 0x5825670 decode the same element type in 635 and 633 bytes. The harness gives
  635 when `<Vec<T> as Drop>::drop` is compiled in the decoder's unit and 633 when ThinLTO
  imports it.

[harness/](harness/) models this with one switch, `--cfg apart`, which pads the unit that must
stay separate. One build gives all 11 `Vec` decoders from 0x232be90 to 0x232dae0, and the other
gives five of the 0x5825000 group. The other nine come from the harnesses that first matched them.

## Limits

- The unit split is an inference from this compiler's behaviour. Original module and crate names
  are not established, and the padding functions have no counterpart in the target.
- LLVM pads the last FDE of an object to 8 bytes; the linked file pads to 4. Four trailing zero
  bytes are dropped in that case only.
- Element types remain stand-ins known by layout and drop behaviour.
- 0x232dd30 is still unmatched. The component identity gate stays false.

## Controls

All rejected: 350 programs and 400 exception tables of other windows, 1,434 and 684 single-bit
changes to them, and 25 longer ranges. The test also rejects the 11 tables of the first builds.

## Reproduce

```sh
p=research/work-items/RE-005-node115-bincode-fork-container-unwind-records
python3 -B $p/verify.py --check      # committed compiler output
python3 -B $p/verify.py --rebuild    # offline recompile, identical records required
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_container_unwind_records_115
```

Next question: which other serialization bodies have equal code but a different exception table?

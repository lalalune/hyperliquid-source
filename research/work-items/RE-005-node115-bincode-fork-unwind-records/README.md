# RE-005 · Unwind records of 52 serialization windows

- Component: `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), the three existing source harnesses below.
- Question: do the `.eh_frame` records of the registered serialization bodies match the compiled
  objects, not only the code bytes?

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) is the raw output of
`verify.py --rebuild --registry`, which recompiles all three harnesses and checks every record.
[The unit test](../../../tests/test_bincode_fork_unwind_records_115.py) repeats the target-side
comparison and the controls without a compiler.

Proof of change: [verify.py](verify.py) binds each window to one compiled function, reads that
function FDE and CIE from the object `.eh_frame` (start found through its `R_X86_64_PC32`
relocation), and compares them with the target. [records.json](records.json) holds the compiled
records.

## Result

| Check per window | Equal |
| --- | ---: |
| Compiled body equals target outside relocation fields (binding) | 52/52 |
| FDE address range equals the window size | 52/52 |
| FDE augmentation length, call frame program and padding, byte for byte | 52/52 |
| CIE record, byte for byte (one `zR` CIE, no personality, no LSDA) | 52/52 |
| `.eh_frame_hdr` search-table entry points at that FDE | 52/52 |

52 windows, 12,858 code bytes, 1,268 FDE program bytes. 13 windows are leaf bodies whose program is
empty padding; 27 programs are distinct.

| Harness | Windows |
| --- | ---: |
| [cross-CGU callers](../RE-005-node115-bincode-fork-cross-cgu-reloc-placements/) (`caller_a/b/c`, thin LTO) | 33 |
| [bincode-fork CGU](../RE-005-node115-bincode-fork-cgu-reloc-placements/) (cargo, thin LTO, jemalloc) | 18 |
| [gate-closure source](../RE-005-node115-bincode-fork-gate-closure/lib.rs) (`cold_invalid_int`, 0x5822700) | 1 |

## Observations, inferences and limits

- Observation: all 52 extents were already registered as code windows (51 in
  `research/byte-windows/fp-serialization.json`, 0x4e04fc0 in `research/byte-windows.json`). This
  packet adds no code window and no code bytes. It adds the unwind dimension for those windows.
- Observation: no window in scope has an LSDA, so there is no `.gcc_except_table` to compare here.
- Observation: five windows have a next FDE with the same range and program (twin decoders).
  For them the unwind record alone does not identify the function; the body binding does.
- Observation: the three `fp_cold_invalid_int_*` functions of the gate-closure source compile to
  the same 14 bytes; the record uses the first. The FDE program is empty for all three.
- Inference: for these windows the CFA programs follow from the compiled prologues and epilogues,
  so their equality is expected once the code matches. It is still checked, not assumed.
- Not covered: the other 12 registered serialization windows (ten `Visitor::expecting` bodies,
  the signing word 0x5821f30, the limb decoders 0x2cd7d90 and 0x5821540). Their compiled bodies come
  from other packets whose builds are not replayed here. The component denominator, caller-crate
  codecs and the identity gate stay open.

## Controls

All rejected (1,456): each record against every other distinct program, a flipped bit in its
program, and a range one byte longer.

## Reproduce

~~~sh
p=research/work-items/RE-005-node115-bincode-fork-unwind-records
python3 -B $p/verify.py --check --registry
python3 -B $p/verify.py --rebuild
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_unwind_records_115
~~~

`--check` compares the committed records with the target and needs no compiler. `--rebuild`
recompiles the harnesses and needs the `tikv-jemallocator` crates of the CGU harness lockfile in the
cargo cache (`cargo +1.95.0 fetch --locked` in that harness). The target is parsed, never executed.

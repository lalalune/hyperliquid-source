# RE-005 · Unwind records of 65 serialization windows

- Component: `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), the six existing source builds below.
- Question: do the `.eh_frame` records of the registered serialization bodies match the compiled
  objects, not only the code bytes?

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) is the raw output of
`verify.py --rebuild --registry`, which recompiles all six source builds and checks every record.
[The unit test](../../../tests/test_bincode_fork_unwind_records_115.py) repeats the target-side
comparison and the controls without a compiler.

Proof of change: [verify.py](verify.py) binds each window to one compiled function, reads that
function FDE and CIE from the object `.eh_frame` (start found through its `R_X86_64_PC32`
relocation), and compares them with the target. [records.json](records.json) holds the compiled
records.

## Result

| Check per window | Equal |
| --- | ---: |
| Compiled body equals target outside relocation fields (binding) | 65/65 |
| FDE address range equals the window size | 65/65 |
| FDE augmentation length, call frame program and padding, byte for byte | 65/65 |
| CIE record, byte for byte (one `zR` CIE, no personality, no LSDA) | 65/65 |
| `.eh_frame_hdr` search-table entry points at that FDE | 65/65 |

65 windows, 14,549 code bytes, 1,460 FDE program bytes. The scope is the 64 windows that
`research/byte-windows/fp-serialization.json` held for `serialization` when the packet was made, plus
0x4e04fc0. It is not every window carrying `component=serialization`. At that commit there were 74: the 64 above, nine
upper-twin windows in `research/byte-windows.json` (of which only 0x4e04fc0 is in scope) and one in
`research/byte-windows/dep-rust-core-01.json`. Windows registered later are not covered either. 23 windows are leaf
bodies whose program is empty padding; 30 programs are distinct.

| Harness | Windows |
| --- | ---: |
| [cross-CGU callers](../RE-005-node115-bincode-fork-cross-cgu-reloc-placements/) (`caller_a/b/c`, thin LTO) | 33 |
| [bincode-fork CGU](../RE-005-node115-bincode-fork-cgu-reloc-placements/) (cargo, thin LTO, jemalloc) | 18 |
| [gate-closure source](../RE-005-node115-bincode-fork-gate-closure/lib.rs) (`cold_invalid_int`, 0x5822700) | 1 |
| [byte census](../RE-001-node115-first-party-byte-census/) (ten `Visitor::expecting` bodies) | 10 |
| [signing bindings](../RE-008-node115-consensus-signing-bindings/) (signing word 0x5821f30) | 1 |
| [signature limbs](../RE-008-node115-consensus-signature-limbs/) (`[u64; 4]` decoders 0x2cd7d90, 0x5821540) | 2 |

## Observations, inferences and limits

- Observation: all 65 extents were already registered as code windows (64 in
  `research/byte-windows/fp-serialization.json`, 0x4e04fc0 in `research/byte-windows.json`). This
  packet adds no code window and no code bytes. It adds the unwind dimension for those windows.
- Observation: no window in scope has an LSDA, so there is no `.gcc_except_table` to compare here.
- Observation: 15 windows have a next FDE with the same range and program (twin decoders).
  For them the unwind record alone does not identify the function; the body binding does.
- Observation: the three `fp_cold_invalid_int_*` functions of the gate-closure source compile to
  the same 14 bytes; the record uses the first. The FDE program is empty for all three.
- Inference: for these windows the CFA programs follow from the compiled prologues and epilogues,
  so their equality is expected once the code matches. It is still checked, not assumed.
- Not covered: the eight other upper-twin serialization windows in `research/byte-windows.json`, the
  dep-rust-core serialization window, windows registered after this packet, and serialization code outside the
  registered windows. The component function
  denominator, caller-crate codecs and the identity gate stay open. The limb decoders are bound
  through the RE-008 `limbs.rs` source, which reproduces bytes, not the original spelling.

## Controls

All rejected (2,015): each record against every other distinct program, a flipped bit in its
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
recompiles the builds. It needs the `tikv-jemallocator` crates of the CGU harness lockfile
(`cargo +1.95.0 fetch --locked` in that harness) and `bincode-2.0.1.crate` (SHA-256
`36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740`) in the cargo cache. The limbs
build runs its own compiled unit tests, as in RE-008. The target is parsed, never executed.

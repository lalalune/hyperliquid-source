# RE-002 #11389 · StackJob::execute of the timeout-check rayon joins in node #115 (part p20)

- Component: foundation; dependency: vendored-crates (rayon 1.10.0, rayon-core 1.12.1). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node is run. No gate is requested.

## Result

Three complete node functions equal, outside their relocation fields, the bodies that rustc 1.95.0 emits for the
`main-u6` build of the harness of `RE-002-node115-timeout-verify-jobs` (copied unchanged into `harness/`):

| Node function | Bytes | Raw-equal | Fields | Job |
|---|---:|---:|---:|---|
| `0x5660fb0` | 816 | 760 | 18 | job B of the `join_context` at 0x54532c0 (helper over `vec::DrainProducer`, calls 0x5b3bd10) |
| `0x5663bf0` | 864 | 808 | 18 | job B of the `join::call` joins at 0x544b280 / 0x59defb0 (slice helper 0x5b37b70) |
| `0x5664ce0` | 908 | 852 | 18 | job B of the `join_context` at 0x54517c0 (slice helper 0x5b37b70) |

2,588 bytes newly registered (2,420 raw-equal) in `research/byte-windows/dep-p20-timeout-verify-execute.json`.
For each function the length, every byte outside the fields, the unwind program and the exception table are equal,
and every field resolves to the address bound to its symbol in `cases.json` (`records.json` keeps each field).
The six thread-local fields per function (`tls:-1120`, the panic-count cleanup) are checked by
`tools/byte_progress.py`. Its panic-cleanup pattern now accepts the two payload saves these bodies have
(`mov r15, rax` and `mov [rsp+8], rdx`). That check is why the source packet left these three bodies open.

Callee basis (`records.json`, `referents`): the two bridge helpers 0x5b37b70 / 0x5b3bd10 are bound by their
place in the caller only (harness bodies differ: 1545 / 1614 bytes built, 1444 / 1299 in the node);
`_rjem_sdallocx` is not compiled by the harness; every other callee compiles to a body equal to the node
function. All callees are already registered by other packets.

## Method

`verify.py` and `harness/` are copies of `RE-002-node115-timeout-verify-jobs`. `cases.json` keeps only the
`main-u6` build, that packet's symbol bindings plus three rayon-core bindings added here
(`Sleep::wake_specific_thread` 0x5bc0de0, `Arc<Registry>::drop_slow` 0x5bc2520, `AbortIfPanic::drop` 0x5bbf660),
and three cases selected by symbol and node length.

- `python3 verify.py` replays `records.json` and `bodies.bin` against the node.
- `python3 verify.py --controls` replays with corrupted inputs (21 rejected, 6 not applicable).
- `HLM_TARGET=<dir> python3 verify.py --rebuild` rebuilds the harness (rust 1.95.0, crates offline) and requires
  the same bodies.

`offline.log` has the commands and outputs of the rebuild, the controls and the per-field dump.

## Limits

Type names (`Fault`, element types, closures) come from the stand-in harness, not from the node. The codegen-unit
count (6) is a build device. The bridge helpers these jobs call are not matched here.

# RE-011: does the Bridge2 withdrawal-record body of node #115 rebuild byte for byte?

- Component ID: `bridge` (acceptance issue 3917). No other component is claimed here.
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`, 105,896,032 bytes).
- Source commit / reference commit: independently authored Rust in `src/bridge/identity115/wave1`; no reference source.
- Claim status: observation for the byte comparison; inference for every name and for the layout models listed below.
- Scope included: one complete `.eh_frame` FDE, the Bridge2 withdrawal bookkeeping body `0x44d83f0..0x44d8583`.
  Scope excluded: their callees, the other bridge FDEs (see "Results and limitations"), data, vtables and unwind tables.
  No acceptance gate is requested.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-bridge-identity-wave1/verify.py --self-test
(cd research/work-items/RE-011-node115-bridge-identity-wave1 && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_bridge_identity_wave1_115 -v
```

`verify.py` needs `rustc 1.95.0 (59807616e 2026-04-14)` for `x86_64-unknown-linux-gnu`, works offline, executes
nothing from the target and writes only to a temporary directory. It copies `lib.rs`, `stubs.rs` and the allocator
shim there, builds three PIC rlibs with `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1`,
then builds a bin with the same flags plus `-C lto=thin -C save-temps` and reads the post-LTO object of the
reconstruction crate. The final link step is expected to fail because the allocator's C symbols are never
provided; nothing is linked or run. `--stored` skips the rebuild and rechecks the committed bytes only.
Observed output is in `comparison.log`.

## Evidence

Addresses are virtual addresses in `.text`; the window is one complete FDE (checked with `tools/fde_extents.py`).
Raw target disassembly of the window is in `target-disassembly.txt`.

| Window | Bytes | Role (inferred) | Evidence for the role |
| --- | ---: | --- | --- |
| `0x44d83f0..0x44d8583` | 403 | Bridge2 withdrawal record and balance debit | panic locations `0x648c418`/`0x648c430` (`l1/src/bridge2.rs:145:95`, `:147:68`), literal `bridge2 withdrawal balance bug` at `0x7d30e2`, `cmp word [rsp+0xb0], 0x1a2`, `sub` on `[rbx+0x1c8]` |

Build-shape observations that the rebuild depends on, read from this window:

- Calls into other crates go through the GOT (`ff 15`), calls inside the code unit are direct (`e8`): rlibs are
  position independent and symbols outside the unit are not assumed local.
- The error value is passed to an out-of-line destructor (`0x44e0810`) on the unwind path, and the body carries
  its own terminate pad.

## Implementation and comparison

- Rust: `src/bridge/identity115/wave1/lib.rs` (`#![forbid(unsafe_code)]`), boundary model `stubs.rs`, allocator
  support `src/bridge/identity115/support/jemalloc_shim.rs` (the only `unsafe`, not compared). No Cargo graph: the
  three crates are built directly with rustc; there are no third-party dependencies.
- Comparison: `tools/byte_progress.py::compare` on the complete body, masking only the four-byte fields named by the
  object's own `SHT_RELA` rows (PC32, PLT32, GOTPCREL). No relaxations, no other normalization.
- `records.json` holds per-window digests, relocation rows and byte counts; `bodies.bin` is the concatenation of the
  rebuilt bodies. A second rebuild must reproduce both exactly (the default mode of `verify.py`).
- Layout models, not recovered definitions: the error
  value (16-bit tag with 418 values, 112 bytes, 16-byte alignment), `Bridge2` reduced to the ledger at `+0x80` and
  the balance at `+0x1c8`, and the key/value records passed to the ledger insert.
- Negative controls (`--self-test`, 6/6 rejected): one flipped non-relocation byte, window shifted by one byte,
  relocation rows removed, wrong target digest, a relocation row widened to eight bytes, the body reversed.
- Tests: `tests/test_bridge_identity_wave1_115.py` (rebuild, comparison, controls, manifest, registry agreement).

## Results and limitations

| Metric | Value |
| --- | ---: |
| Windows compared | 1 |
| Bytes compared | 403 |
| Raw-equal windows | 0 |
| Relocation-qualified windows | 1 |
| Unmatched windows | 0 |
| Raw-equal bytes | 342 / 403 |
| Non-relocation bytes equal | 335 / 335 |
| Relocation fields masked | 17 (68 bytes) |

- This is one selected body, not a component denominator. The `identity` gate stays open.
- Equality is shown for instruction bytes outside relocation fields. Call targets, data addresses, the callee
  bodies, `.rodata`, vtables and LSDA are not compared.
- Names of functions, fields and types are descriptive. The error enum's variants and the ledger type are opaque.
- Withdrawn from this packet before publication: rebuilds of the request encoders `0x44e6980`, `0x44e96a0` and
  `0x44e6c40` (357, 405 and 420 B, relocation-qualified with a layout model of the token type). Main registered
  those windows first in `RE-001-i3917-bridge-abi-and-state-serialize`, which builds them as `ethers-core` 2.0.14
  `AbiEncode` tuple instantiations; that attribution (vendored generic code, not first-party bridge source)
  supersedes the model used here, so they are not claimed again.
- Tried and not matched, same build recipe: `(address, bytes32)` encoder `0x4302cd0..0x4302e41` (369 B, only
  caller `0x4526e40`): closest rebuild is 373 B; it keeps the second element pointer in a fourth callee-saved
  register for the unwind path where the target recomputes it. Not registered.
- Open bridge FDEs without a window after this packet include `0x44e8f00` (1,940), `0x44ea040` (1,972),
  `0x4526230` (3,088), `0x4526e40` (696), `0x44d7b10` (1,015), `0x44d7f10` (1,234), `0x154d390` (5,594) and
  two of the three Bridge2 state serializers.

Next question: which first-party source shape of `0x44d7b10` (withdrawal request validation, error codes 0x154 and
0x94, `l1/src/bridge2.rs:177`) reproduces its 1,015 bytes?

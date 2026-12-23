# RE-012 · #3927 · Ten read closures of the profiled reader-writer lock

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; addresses are linked ELF virtual addresses. Partial
identity evidence, no gate change.

## Result

| FDE | Bytes | Raw equal | Read under the lock | Result |
|---|---:|---:|---|---|
| 0x2a42560 | 1,276 | 1,108 | word +0x10 of a three-word state | register |
| 0x2a49610 | 1,744 | 1,560 | 0x2667140(chain, flag) | 48 bytes, cleanup 0x29ef790 |
| 0x4fbd410 | 1,284 | 1,125 | word +0x28 of the boxed chain | register |
| 0x4fbde20 | 1,341 | 1,183 | word +0 and f64 +8 | register pair |
| 0x4fc1160 | 1,276 | 1,117 | word +0x38 | register |
| 0x4fc5d70 | 1,385 | 1,218 | 0x4dfe6d0(capture, state +0x450) | none |
| 0x4fc7980 | 1,527 | 1,342 | 0x4e06630 then 0x52409f0 three times | inverted equality |
| 0x4fc7f80 | 1,715 | 1,528 | 0x4fbac40(state) | 40 bytes, cleanup 0x4f30670 |
| 0x4fc8640 | 1,414 | 1,248 | 0x4faca70(capture, capture, chain) | none |
| 0x4fc8bd0 | 1,765 | 1,578 | clone of the ordered map at +0x38 | 24 bytes, cleanup 0x5242510 |

All ten complete FDE ranges, 14,727 bytes, equal the compiled bodies outside
actual object relocations. Every field resolves to the one address bound to
its symbol in [cases.json](cases.json). Pooled constants are compared by
content. The unwind programs and the exception tables are identical.

## What the bytes determine

- The lock layout is shared with the [info server closures](../RE-012-info-profiled-reply-reads-115/README.md):
  tracking at +0x28, writer stamp +0x118, origin +0x120, sampling flag +0x6a0,
  raw lock +0x6a8, data +0x6b0. The enabling flag follows the data, so its
  offset gives the protected size: 0x18, 0x28, 0x40, 0x68 or 0x470 bytes.
- The writer stamp is an atomic load reached through a cross-crate accessor.
  With a plain load the four closures that read words directly place the
  sign byte of the first interval after the data load instead of before it.
- Six functions receive the lock and the call site directly and are called
  as functions. Four receive a closure environment with the captures between
  the lock and a borrowed site, and copy the 24-byte site first.
- 0x4fc7f80 and 0x4fc8bd0 do not return the result address in RAX. That
  requires the reader and its caller to share a codegen unit; the other
  indirect result, 0x2a49610, returns it.
- The measurement orders wait and held before the value in memory, seen in
  0x4fc8bd0 and 0x4fc7f80 where the whole tuple is copied after sampling.
- 0x4fc8640 passes two captures and the chain to the home node gate
  0x4faca70, and 0x4fc5d70 passes one capture and the address of the chain
  box to 0x4dfe6d0, whose panic locations are in execution_state.rs.

## Assumptions and models

Callee bodies, result contents, the sampler, the recorder and the two lazy
statics are placeholders. State types fix only size, offsets and ownership.
Names of states and results are descriptive. `component` follows the function
inventory where it names one; the closures it lists only as standard library
code are credited to node-runtime because their callees and callers are there.
The vtable and location fields are bound by address, not compared by content.

## Controls

`verify.py --controls` rejects, for each of the ten functions, a flipped
fixed bit, a removed relocation, exchanged symbols of two indirect fields,
a changed exception table, a changed unwind program, a changed constant and
a shortened body. Harness tests run only the probe: values on the untracked
and tracked paths, zero, early and future writer stamps, and release of the
guard when a reader panics.

## Reproduce

rustc 1.95.0, edition 2024, opt-level 3, ThinLTO, 16 codegen units, overflow
checks, vendored path dependencies, no network.

```sh
p=research/work-items/RE-012-node115-profiled-reads-01
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml" --target-dir work/pr-test
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[records.json](records.json) holds fields, bindings, unwind programs and
exception tables; [bodies.bin](bodies.bin) the compiled bodies in table order.

## Remaining gaps

The same source is close for further members of the family. 0x4fc1660 and
0x2a59e90 clone one shared counter and differ in the spill of the clone.
0x2a4e390 captures a 20-byte user by value and differs only in the order in
which the two halves of the site are copied. Linked placement is open.

## Owner correction (info-api lead, issue 3921, 2026-12-23)

0x4fc7980 moves to consensus and 0x4fc1160 to node-runtime (cases.json, records.json and the registry shard). The component first came from an older
info-api inventory. The caller walk in RE-001-node115-function-owners/info_api_moves.py (HOP_MOVES) shows that each
closure is called only from a generic foundation lock wrapper, whose callers have proved own-Location owners outside
info-api. Bytes, relocations and records are otherwise unchanged; the replay below still verifies.

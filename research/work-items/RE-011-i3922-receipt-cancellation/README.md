# RE-011 · #3922 · Cancellation during two receipt reads

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`, Slice C. Which nested
future and store does each receipt request release when cancelled?

## Evidence

- Change types: non-ui
- Proof of change: Two previously absent complete handler drop FDEs now match the [Rust reconstruction](receipt.rs) under object relocations. The [records](records.json) retain the input hashes, FDEs, route, raw differences, every operand and exception tables.
- Runtime logs: [Offline rebuild](offline.log). Neither executable was run.
- Test results: Python 3.12, pyelftools 0.33, rustc 1.95.0, edition 2021, -O, overflow checks and one codegen unit. Both builds agreed. The evm-rpc crate passed 95 tests. The verifier rejects a changed pending tag, short body, missing relocation, substituted callee and swapped same-size Rust variant for each handler.

```sh
d=research/work-items/RE-011-i3922-receipt-cancellation
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Observed ELF VAs and frame offsets

The batch 4 registration records give the request tables. The verifier
resolves their poll slots through RELATIVE relocations, decodes the RIP
LEAs inside those polls and reads the handler drop and poll slots.
Both handler frames have size 512 and alignment 8.

| Method | Request LEA | Table | Handler poll | Drop FDE (end exclusive) |
| --- | --- | --- | --- | --- |
| eth_getBlockReceipts | 0x2d0d7ce | 0x6445638 | 0x2a238e0 | 0x29eb2f0..0x29eb356 |
| eth_getTransactionReceipt | 0x2d09c8a | 0x64456e0 | 0x2a26d40 | 0x29eb610..0x29eb676 |

Both return unless byte +0x1f8 equals 3. The block path tests +0x1f1
and +0x1d9 for 3 before releasing +0x108. The transaction path tests
+0x1e0 and +0x1c0 before releasing +0xc8. Both call 0x29e6c90 for the
child. The outer pending path always releases the store via 0x29e4c10
at +0x38 or +0x30 respectively, including on unwind from child cleanup.
The handler at 0x2a238e0 calls the shared selector read at 0x2a23d76.
The transaction path calls 0x2698760 at 0x2a2712c and 0x2a191e0 at
0x2a27285. The model uses a position lookup and a direct reader here.

## Limits

Batch 5 supplies the store, reader and opaque error types. The model
retains a pair across the transaction read and omits receipt conversion.
Moving the transaction read through the shared selector instead gave
the wrong child offset (+0x100). Only the two cleanup bodies qualify.
The precise types, returned values, helper bodies and poll semantics
need separate comparisons. The component identity gate remains open.

The unlinked object has 165/204 raw-equal bytes, zero raw-equal bodies
and 164/164 equal bytes outside ten four-byte PLT32/GOTPCREL fields.
Each symbol has one destination and vice versa. No data literals, jump
tables or relaxations occur. Both 28-byte LSDA sections agree verbatim,
including the landing pads for cleanup and double panic. The comparison
does not establish complete CFI or linked identity.

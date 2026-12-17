# RE-008 · #3926 · RPC transaction store wrapper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `5b5061340959e1be67ecc18fa4ee64faa3dcf748`. This is the next
uncovered closure entry by size, `0x4fbbdc0..0x4fbbf49`. Its sibling for
block values remains open.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2) and the locked Cargo registry packages cached.
The capture used CARGO_HOME=/usr/local/cargo for the comparison build.
The main crate has no new dependency.

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-4
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes two fresh builds, corruption
controls, all 256 sample flags, full key and owner checks, and unwind tests.
The repository suite is separate.

Proof of change: [Records](records.json) contain the unscheduled baseline,
complete ordered bindings and raw difference offsets.
[Rebuilt section](rebuilt.hex) contains only the independently built Rust body.

Runtime logs: [Static comparison and Rust tests](validation.txt).
No node or comparison probe execution.

## Native observations and reconstruction

The [RPC FIFO packet](../RE-010-node115-rpc-store-fifo/README.md) binds
the transaction insertion to `0x57e69b0`. The wrapper takes three pointers,
acquires the byte lock, copies the full 32-byte key, passes lock+8 to the
mutation and releases before sampling. The three clock calls target
`0x5c842e0`. Both elapsed-time calls target `0x5c84210`. The check at
`0x4fbbea3` requires exactly one at offset 0x320. Only then is 50 passed
through slot `0x64e1028`. The result is unused. The caller Location at
`0x649fa20` resolves to `node/src/consensus/rpc.rs`, line 175, column 71.
The verifier stages whitespace to reproduce those coordinates.

[Crate implementation](../../../src/node115-consensus/src/rpc_store.rs)
uses a guard and transfers one Arc into the mutation. A failure during
acquisition releases the captured reference. Once inside the mutation,
the guard unwinds separately. The [probe](root.rs) uses parking_lot 0.12.4
and opaque storage to model the observed offsets. Its mutation and the
[backend](backend.rs) are comparison boundaries. Payload layout, sampler
algorithm, actual map implementation, helper identity and original build
options are outside this result.

## Compiler comparison

The unmodified ThinLTO unit gives 372 bytes. The [forwarding step](forward.py)
checks a private two-pointer capture initialized in the entry block. Neither
field can be written again before its last read. The sole escaping use is
a slow reference release with no path back to a read. Three loads can
therefore reuse the original stored pointer values. LLVM eliminates the
dead loads, verifies the module and emits the object using the batch 1
[compiler](../RE-008-node115-consensus-identity-batch-1/compile.py).
The step rejects a volatile store. It has no target image or comparison input.

Of 393 positions, 335 agree raw and 329/329 agree outside the 16 four-byte
RELA fields. With fixed S + A - P placements all 393 agree. Mutating a
lock instruction, flag, sample argument or decrement fails masked comparison.
Each changed displacement fails the full prediction. This adds one
relocation-qualified window and no raw-equal body. No completion gate changes.

# RE-011: node #115 EVM table loader `0x38c2690` (`evm_db.rs`)

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** does independently written Rust compile to the complete function
`0x38c2690..0x38c2a3e`, which reads the cached hashes beside a checkpoint and
loads the three EVM state tables?

**Result:** yes. All 942 bytes are equal outside 30 relocation fields
(833 equal before relocation). This closes one of the 10 functions that the
[closure packet](../RE-011-node115-evm-closure/README.md) lists by panic location.

## Observations

- The path is the checkpoint directory (row `+0x08`, `+0x10`) plus `/lt_hashes.json`.
- The reader `0x422e730` gets that path and the caller location `l1/src/evm/evm_db.rs:189:67`.
- On success all three cached hashes are used. On any error the error is dropped
  without being reported, and all three tables get no cached hash.
- Column families `0x1a`, `0x1b` and `0x1c` are opened through `0x3d4cbe0`,
  `0x3d4c7c0` and `0x3d4d000`, then loaded by `0x3c27f30`, `0x3c284f0` and `0x3c28210`.
- The three 0x908-byte tables and the database handle form one 0x1b20-byte value.
- The loader always writes `lt_hashes.json` back through `0x38c2580`, including
  after a successful read.
- The success arm forces the lazy static at `0x64f01c0` and ignores its value.

## Inferences and limits

- Names are descriptive. `accounts`, `contracts` and `storage` follow the
  [loaded tables packet](../RE-009-node115-loaded-evm-tables/README.md).
- The lazy static check must be inlined only at link time. Inlined earlier, its
  acquire load blocks copy forwarding and the body grows to 1,044 bytes. So the
  check probably sits in a small function in another codegen unit.
- The reader needs a thin wrapper that takes `&String`, also inlined at link time.
  Passing `&str` directly gives 951 bytes. Other source shapes may exist.
- `anyhow` 1.0.86 fits the error drop. A stand-in error whose drop is marked
  `#[inline]` leaves one instruction out of order. Other versions were not tried.
- Every callee is a stand-in for a signature and layout. Their bodies are not
  recovered here, and operand targets are checked as addresses only.
- Linked placement and the callers are not compared.
- The `evm` identity gate stays false.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks. All
dependencies are vendored in this repository, so no registry is needed.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-5 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-evm-identity-batch-5/verify.py --rebuild
```

Nine controls must fail: a flipped byte, a truncated body, a shifted target, a
missing relocation, an inconsistent operand binding, two swapped table loaders,
a wrong path template, a wrong caller location and a wrong loader slot.

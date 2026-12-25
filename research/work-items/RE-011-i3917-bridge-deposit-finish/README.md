# RE-011 · #3917 · Bridge2 deposit finish step

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x44d6680..0x44d69e7`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

The [recheck packet](../RE-009-i3923-deposit-recheck-credit-115/) describes
the rule. The step takes the owner, the event, the report and the time. It
stores a finished row at owner +0x160, queues the event at +0x60, and adds
amounts of at least 5,000,000 to +0x1c8 for blocks above +0x1d0. The compiler
output adds these facts:

- The finished row is flat, 40 bytes: amount, time at +8, user at +0x14.
- A key that is present already is still bounds checked, at
  `base/src/l1_map/entry.rs:60:13`. The new row is checked at `64:17`.
- Between the block and amount tests the step forces a lazy static at
  `0x64f01c0` (state word +0x18) and does not use its value.
- The queue grows through GOT slot `0x64e2790`, not by a direct call.

## Reconstruction

[probe.rs](probe.rs) takes the event by value. A shared borrow reads the
present row, and the insert helpers are inlined from another codegen unit.
Rust shares `#[inline(never)]` generic functions from an upstream crate. With
the row types and one use of the queue in [rows](rows/lib.rs), the growth call
goes through the GOT as in the node. With all types in one crate it is a
direct call, one byte shorter. The names and the crate split are inferences
from code generation. The Rust source of the node is unknown.

`0x44d6680` is 805/871 bytes raw equal and 799/799 equal outside its 18
relocation fields.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-deposit-finish
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/deposit-finish
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots,
the panic text and the four source locations. It rejects every single-byte
flip, each omitted or redirected field and a truncated body.
[Four tests](probe.rs) cover the layout, both map forms, the amount and block
limits and the overflow. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The four callees `0x3ccbbb0`, `0x454e400`, `0x3710370` and `0x455ef60` have
  windows of their own. Only the calls to them are checked here. In this
  build the entry search and the tree insert differ from the node.
- The value of the lazy static is unknown. RE-001-i3917-bridge-retain-predicates names its initializer, `0x1568de0`. The overflow
  reporter `0x4524e40` is external.
- `-import-instr-limit=40` and the PIE model stand in for the import and
  linkage decisions of the full program. They are not claimed as node flags.
- Unwind records were not compared.

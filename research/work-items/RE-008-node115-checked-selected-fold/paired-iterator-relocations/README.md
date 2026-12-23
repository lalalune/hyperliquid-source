# RE-008 #3926 paired iterators for the checked quorum folds

Consensus dependency study against Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. New harness and replay
are MIT. Rust 1.95.0 alloc remains MIT OR Apache-2.0. Only static ELF
inspection and local Rust builds/tests are involved.

## Question and prior evidence

Can one small build reproduce both concrete iterator dependencies of the
[foundation comparison](../../RE-001-node115-foundation-quorum-fold/README.md)?
The integrated build there emitted a 162-byte row iterator. The [selected
fold](../README.md) and [arena model](../../RE-014-tree-next-115/README.md)
already describe traversal. The wave-20 catalogue already counts these as
rust-alloc. This adds a paired, independently reproducible source comparison
and relocation check for these particular consumers. No new window or
first-party coverage is requested.

## Reproduce

Run from the repository root on Linux x86-64 with Rust 1.95.0, GNU binutils
2.42 and Python 3.12.3. The replay uses the existing ignored work directory.

```sh
p=research/work-items/RE-008-node115-checked-selected-fold/paired-iterator-relocations
python3 "$p/replay.py" > work/paired.log
diff -u "$p/offline.log" work/paired.log
cargo test --offline --locked --manifest-path src/node115-tree-next/Cargo.toml --target-dir work/i3926/test
```

The packet builds iter.rs twice with `rustc -O -C codegen-units=2 --crate-type rlib`
and once with one unit. No Cargo dependencies or linking are needed for this
probe. The script uses readelf -wf, ar x, nm, objdump -r and objcopy
--dump-section. All addresses below are original ELF VAs. In this pinned
image subtract 0x1000 for .text and 0x2000 for .data.rel.ro file offsets.
.rodata and .rela.dyn use identical VA and file coordinates. These mappings
can be checked with `readelf -WS artifacts/node/115/hl-node`.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) retains both complete FDE comparisons,
raw target and object hex, identical object hash, relocations and controls.
[tests.log](tests.log) records eight passing tree-next tests on the base.
They exercise the existing adapter separately.

Proof of change: The call at 0x422e363 targets 0x37c4430..0x37c4644.
The selected fold calls 0x37c5980..0x37c5b96 at 0x43516e7 and 0x4351727.
The existing [caller disassembly](../../RE-001-node115-weighted-comparison/comparison.objdump.txt)
tests RAX before adding through RDX at 0x422e3b1 with carry rejection.
The [first fold](../../RE-001-node115-weighted-comparison/first_fold.objdump.txt)
uses the key pointer in RAX. The replay checks all three E8 destinations.

| Iter value for 20-byte key | One unit extent | Two units raw | Outside relocations | Resolved |
|---|---:|---:|---:|---:|
| u64 | 516 | 516/532 | 516/516 | 532/532 |
| () | 518 | 518/534 | 518/518 | 534/534 |

Runtime logs: The offline comparison checks each of four signed rel32 fields
per body with destination minus four minus field VA. Only these fields
are excluded from the middle comparison. Two PC32 references select 24-byte
Location records at 0x646ebd8 and 0x646aa60, navigate.rs 534:47 and 161:36.
Their RELATIVE pointers target the same 95 bytes at 0x43a956 as the object
filename. Both GOTPCREL operands name core::option::unwrap_failed and reach
0x64df830, whose RELATIVE addend points to FDE start 0x1680c10.
No target bytes enter the build. Each body rejects a short build and
independent single-bit changes to code, displacement, caller, Location line
and filename in memory after authentication.

## Limits

The pair is a layout witness. Original nominal types, the original build
recipe, exception tables, panic implementation and integrated caller
equivalence remain unresolved. No gate change. Next compare the upstream
selected-fold producer at 0x43516d0 with its concrete iterator calls retained.

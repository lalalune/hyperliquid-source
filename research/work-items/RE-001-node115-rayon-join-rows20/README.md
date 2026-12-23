# RE-001 #11389 #3929: rayon join closures for collects of 20-byte rows

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bd75c83723`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,468 bytes, 2,243 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5449e80` | 1,234 | main-u2 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::Drai` |
| `0x544cfa0` | 1,234 | main-u2 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::Drai` |

Builds: `main-u2` is `harness/Cargo.toml`, 2 units.

The harness collects 20-byte rows (`[u8; 20]`, an address-sized element) through rayon 1.10.0 with `filter_map` and `flat_map`,
from a slice and from an owned vector. The two functions are the closure of `join_context` inside
`bridge_producer_consumer::helper` over `vec::DrainProducer`, reduced into `LinkedList<Vec<Row>>`. They differ from the already matched
0x5451df0 only in the element size: the drain length is multiplied by 20 (`shl rax, 2`; `lea rsi, [rax+rax*4]` at +0x4c3) instead of 24.
rayon-core 1.12.1 and crossbeam-deque 0.8.5 are the releases whose panic locations agree with the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 23 referenced symbols: 11 equal body; 9 different body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_c` | `0x563e1d0` | exact copy of node115-abci-begin-tree-job-5a553a0; every callee and data referen (RE-001-node115-exact-copy-registration) | different body: 303 bytes built, 334 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<rayon_` | `0x5b38120` | nothing | different body: 970 bytes built, 980 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<rayon_` | `0x5b39ef0` | nothing | different body: 970 bytes built, 980 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5445860` | rayon-core (1.12.1) _ZN10rayon_core3job25StackJob$LT$L$C$F$C$R$GT$10run_inline17 (RE-002-node115-rust-vendor-wave6-census) | different body: 380 bytes built, 382 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x54459e0` | rayon-core (1.12.1) _ZN10rayon_core3job25StackJob$LT$L$C$F$C$R$GT$10run_inline17 (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 380 bytes built, 382 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `<crossbeam_deque::deque::Stealer<rayon_core::job::JobRef>>::steal` | `0x4e2d200` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque16Stealer$LT$T$GT$5steal17hb2d (RE-002-node115-tokio-rayon-crossbeam-link) | different body: 482 bytes built, 480 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x565ccf0` | exact copy of node115-abci-begin-tree-job-5665070; every callee and data referen (RE-001-node115-exact-copy-registration) | different body: 745 bytes built, 747 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5665070` | Begin-block tree pruning queued job (RE-009-abci-begin-tree-job) | different body: 745 bytes built, 747 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-rayon-join-rows20/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-rayon-join-rows20/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

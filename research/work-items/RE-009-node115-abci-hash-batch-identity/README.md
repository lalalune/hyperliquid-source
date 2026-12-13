# RE-009 · Hash writers, reduction rows and exact-length batch iteration

Component `abci`, Linux x86-64 node #115. The only target is `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base commit `043140db1f03cf49f10d462436a5f385ad28abb3` plus local reconstruction work. All addresses are link-time ELF virtual addresses. Only the reconstructed code was run.

The question was whether one Rust row layout explains both recursive destruction and all three writer bodies, and which action batch layouts survive an independent comparison of normal and unwind paths.

## Evidence

**Change types:** non-ui

**Proof of change:** The base compiler layout put the index at +40. Both native row loops at `0x2312020` and `0x5b26420` test the child tag at +8, read capacity, pointer and length at +16, +24 and +32 and step by 48. The [layout regression](regression.sh) fails on the base and passes with [ReductionRow](../../../src/node115-abci/src/abci_hash.rs) in declaration order. The fix pins the outer struct. The inner enum is still specific to the observed compiler and target. [Tests](../../../src/node115-abci/tests/root_node.rs) cover field offsets, size and existing reduction vectors.

**Test results:** [Offline output](offline.log) records the base failure, fixed regression, 64 Rust tests per profile, Clippy, formatting of both changed Rust files, focused census checks and catalogue validation. All 59 focused ABCI Python files passed. The full repository run was still in progress at capture. It saw a stale dependency count in the first-party census. The two exact count tests now reflect the registered additions, including 226 bytes in the third input-vector cleanup and two 19-byte Rust formatters in the final increment. A workspace lock check also observed an external arrayvec source during concurrent edits. Both failing checks passed when rerun against the updated tree. An initial isolated invocation lacked rustdoc on PATH. Both profiles subsequently completed with the toolchain directory on PATH. A crate-wide format check reported other differences in hash_signature_tracker.rs, state.rs and tests/integration.rs.

**Runtime logs:** [Offline checks and compiler output](offline.log), [source symbol bytes](bodies.bin), [source relocations, raw offsets and resolved targets](compiled.json), [Rust dependency bytes](core-bodies.bin) and [dependency comparisons](core-compiled.json). No mainnet, captured process, runtime state or private inputs were used.

## Implementation and comparison

[check.py](check.py) checks the digest, unwind index, actual FDE extents, full instruction decode and complete local ELF64 STT_FUNC sections. The two release probes use locked dependencies, rustc 1.95.0, LLVM 22.1.2, optimization level 3, checked overflow, 256 codegen units and ThinLTO. The batch probe uses an LLVM import instruction limit of 250 for the final crate. These are reproducible probe options. The original build flags and crate graph remain unknown. Scratch and fresh-target builds reproduced the same selected records.

| Candidate | Target starts | Bytes each | Raw equal by instance |
| --- | --- | ---: | --- |
| Writer | `0x2bb37c0`, `0x548d8c0`, `0x548dad0` | 515 | 433, 438, 439 |
| Node cleanup | `0x2c9f3b0`, `0x563a8e0` | 209 | 188, 191 |
| Row cleanup | `0x2312020`, `0x5b26420` | 209 | 185, 189 |
| Live mapped iterator | `0x229b760` | 302 | 273 |
| Input vector cleanup | `0x22fc7f0`, `0x5623030`, `0x5b0c670` | 226 | 206, 208, 210 |
| Output vector cleanup | `0x2305400`, `0x5b16ef0` | 261 | 241, 245 |

The 13 whole bodies total 3,883 bytes, with 3,446 raw-equal bytes and zero raw-equal bodies. All 3,383 bytes outside 125 four-byte RELA fields match. The fields comprise 16 PC32, 58 PLT32 and 51 GOTPCREL entries with addend −4. Each corresponds to a decoded branch or RIP displacement, including recursive self calls. No prefix, padding, instruction relaxation or changed non-PC operand is allowed. Corrupting an opcode fails comparison. Corrupting a masked displacement survives the mask and changes the independently decoded destination.

The [writer](hash/src/main.rs) moves a prepared tree into the hash path and acquires the timestamp before constructing the borrowed record. The [original 445-byte candidate](../RE-009-node115-abci-checkpoint-execution/compiled.json) used a different recursive cleanup. Its negative comparisons remain replayable through the [original registry rows](../RE-009-node115-abci-checkpoint-execution/superseded.json). Only one current comparison is counted per target.

The [batch probe](live/src/main.rs) uses a Rayon vector producer, exact length assertion, parallel zip and collection. The native live iterator advances 32 bytes and checks the capacity niche before dereferencing the action vector. Cleanup skips tag `0x1a2` at +0 in 112-byte inputs and +32 in 144-byte outputs. The projected payload types supply owned cleanup and that layout. They do not identify all native variants. The key callback, prepared capture, clock, observation and logging stand in for separate helpers. Probe code is outside the node implementation.

## Calls and data

[links.py](links.py) rechecks the pinned registry via the repository comparison routine and traces direct and RIP-relative fields. Of 125 source relocations, 20 resolve to the selected callee symbol, 50 to named qualified dependencies, 13 to the verified `_Unwind_Resume` PLT import and 12 to identical floating-point constant loads. Four target Locations identify abci_hash.rs:28:37 and state.rs:340:21. Those paths differ from probe paths. The remaining 26 callee references lack source identity. They include the actual capture, digest, observation, emission, collection and payload dispatch code.

The assertion through GOT slot `0x64dfa18` reaches `0x167bbb6`. Its 32-byte Debug table at `0x6407700` has no drop function, size and alignment 8 and a method at +24. The local absolute relocation to the reference shim corresponds to a target RELATIVE relocation to `0x16873c0`. The tail jump reaches `0x1688ef0`. That formatter also matches the previously registered unsigned 64-bit implementation. The usize candidate is retained without a second registration or a unique type claim. The capture formatter references at `0x24a7c50` and `0x5616320` resolve through `0x64df720` to Formatter::pad. The four new Rust core windows total 102 bytes and count only as dependencies.

[Linked destinations](linked.tsv) covers 2,883 external fields in the union of this packet's 114 ABCI comparisons and 41 diagnostic FDEs, yielding 824 distinct effective addresses. For GOT slots the resolved address follows R_X86_64_RELATIVE. For data this can be the first pointer of a record. Of 1,700 direct or RIP-relative call/jump sites, 956 reach relocation-qualified windows, nine reach raw-equal windows, 77 use PLT imports and two reach unequal-extent comparisons. The [original snapshot](linked-original.tsv) records six calls to the formerly unmatched action weight at `0x36c5a80`. [The checkpoint follow-up](../RE-009-node115-abci-evm-filter-identity/README.md) rechecked all destinations after the action weight comparison qualified and additional helpers were registered. Reaching a compared function does not prove the caller intended that symbol. Register-indirect control flow is outside this count.

## Native pairs and remaining work

[pairs.py](pairs.py) compares the complete native instruction streams in [pairs.tsv](pairs.tsv). It records every external PC field and every other altered operand. This is target-to-target evidence only.

* The two action bodies have 25 changed non-PC operands and the end-root bodies have nine. Each difference is +0xb70, including the end-root tag and height at +0x10e8/+0x10f0 versus +0x1c58/+0x1c60. A one-word error in the hypothesis fails at `0x5484961`.
* The tracker pairs change two immediate arguments per pair from 10 to 11. All eight following calls resolve through `0x64e4ea8` to `0x4524e40`. The argument's meaning remains open.
* The slow batch functions at `0x5618890` and `0x5618990` differ in the collection call. The corresponding collectors differ in the producer call. The two producers change the call to `0x57c3bc0` versus `0x57c3a60` and share cleanup at `0x5b0c670`. The two 246-byte wrappers remain without qualified source comparisons.
* The two apply_block ranges have unequal sizes of 6,072 and 6,326 bytes. No offset comparison was assigned. The +0xb70 result is confined to the measured operands.

The snapshot has 114 qualified ABCI bodies covering 30,992 target bytes. Of the 41 source-location FDEs, 16 are qualified (9,701 bytes) and 25 lack qualified comparisons (79,529 bytes). [Offline output](offline.log) lists all 25. Neither set supplies a full-module denominator. The source, data, call, relocation and whole-image identity gate remains open. No progress-gate change is requested.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.14, Capstone 5.0.7 and cached locked dependencies. The scripts write scratch builds under ignored work/abci-close. They never run the captured ELF.

```sh
p=research/work-items/RE-009-node115-abci-hash-batch-identity
export CARGO_NET_OFFLINE=true
make doctor
bash "$p/regression.sh"
python3 -B "$p/check.py"
python3 -B "$p/pairs.py"
python3 -B "$p/links.py"
python3 -B research/work-items/RE-009-node115-abci-checkpoint-execution/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/node115-abci/Cargo.toml --no-deps --all-targets -- -D warnings
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/abci_hash.rs src/node115-abci/tests/root_node.rs
PYTHONPATH=tests python3 -B -m unittest -v test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party test_first_party_byte_census_115
make verify test catalogue-check
make reproduce
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

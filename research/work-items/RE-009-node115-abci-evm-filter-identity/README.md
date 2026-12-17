# RE-009 · ABCI checkpoint selection and state diagnostics

Component `abci`. Sole target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The questions were which rows survive the filter at `0x3d5dca0`, what happens on unwind, and which other state and execution diagnostics share its formatter implementations. The implementation is in [engine.rs](../../../src/node115-abci/src/engine.rs) and [evm_checkpoint.rs](../../../src/node115-abci/src/engine/evm_checkpoint.rs). The tests and evidence use ordinary local files, static analysis of the captured ELF and offline builds of independently authored Rust. No captured executable was run.

## Evidence

**Change types:** non-ui

**Proof of change:** The conditional at `0x3d5ddac` reaches the output copy on a true marker result regardless of height. The previous one-row classifier reported a skipped check and did not expose the resulting vector. [The new integration tests](../../../src/node115-abci/tests/evm_checkpoint_filter.rs) require the marked rows at 0 and `u64::MAX` to survive among ordinary entries, in order and in the same allocation.

**Test results:** [Offline output](offline.log) records 66 ABCI tests per profile, Clippy, formatting, two formatter tests, 56 focused Python tests, the registry checks, the static guard comparisons and the repository-wide run's limitations. The full run encountered failures in registry counts, a workspace lockfile check, a consensus packet cache check and a lockwait fixture digest. All four checks passed in focused reruns. The full run was still active at capture.

**Runtime logs:** [Local compiler, static analysis and test logs](offline.log). [Filter bytes](bodies.bin) and [records](compiled.json), [paired bytes](paired.bin) and [records](paired.json), [live duration bytes](live.bin) and [records](live.json). The binary files hold the local compiler's unmodified STT_FUNC sections. The target is read directly from the authenticated artifact.

## Control flow

The caller at `0x38c615e` passes an output slot and the iterator at stack offset 0x150. The filter reads the buffer, cursor, capacity and end at offsets 0, 8, 16 and 24, followed by three borrowed limits at 32, 40 and 48. The cursor advances by 32 before testing the row. The directory string occupies the first 24 bytes and the height the final eight. These are observations about the compiled layout. The field and type names are inferred.

* The marker path uses the string slice and `/MARKED_FOR_DELETION` at `0x44c7fc`. The regular-file check goes through `0x64e0950` to `0x1500d20`. When true, both capacity branches converge on `0x3d5dd00`, which copies two 16-byte lanes and advances the output pointer. The API keeps the existing `SkippedMarkedForDeletion` classification for bypassing the limits.
* An unmarked height below the minimum reaches the warning at `0x3d5de7a`. Its Location at `0x6479ce0` points to `l1/src/abci/engine.rs`, line 557 column 17. The format is `straggler evm state checkpoint @@ [checkpoint.dir: <debug string>]`. The two values are separately bounded to 10,000 UTF-8 bytes. The adapters append `[...]` when the budget reaches zero. The engine exposes the row to a callback. The offline probe instantiates the formatting and has an independent stand-in for the reporting boundary.
* The comparisons at `0x3d5de85`, `0x3d5de8e` and `0x3d5de98` are unsigned. The conditions are height below upper, at least minimum, and at most maximum. The retained length uses the output distance shifted right five bits. No removal or renaming occurs in this FDE.
* On unwind, the native cleanup calls `0x3d54b40` for the initialized prefix, `0x3d65110` for the iterator tail, then `_Unwind_Resume`. The latter two calls are separate from the prefix's match. The normal branch and cleanup are both included in the unequal collector extents.

[guards.py](guards.py) decodes the actual branches, comparisons and row-copy addresses in both extents. It checks their Boolean models on 9,604 combinations of marker presence, zero/nonzero capacity, and seven unsigned values per input. Four inverted branch controls fail. The model assumes no changes to the captured limits across a warning. It is a static decision check and does not establish runtime equivalence. The 765-byte build loads marker capacity once and tests the minimum in a different order. The target is 784 bytes. All 19 external operands are recorded by order with separate offsets. No common relocation mask, aligned-byte denominator or identity credit is assigned to that pair.

## Comparison scope

[proof.py](proof.py) follows the target's unwind index, FDE and dynamic relocations. [paired.py](paired.py) reads the 41 previously identified source-location FDEs, decodes 66 formatter references from 20 callers, and binds each outer formatter to a specific inner formatter through its object relocation. Three writer tables at `0x6433888`, `0x6482698` and `0x64b0ec0` have the same size and alignment words. Their method slots at +24, +32 and +40 are checked from local R_X86_64_64 to native R_X86_64_RELATIVE. The underlying [LimitedDisplay](../../../src/node115-base/src/limited_display.rs) is independently reconstructed foundation code. The wrappers use the actual Rust instantiations of that code.

| Newly registered comparisons | Whole FDEs | Bytes | Raw equal bytes | Four-byte fields |
| --- | ---: | ---: | ---: | ---: |
| ABCI | 21 | 2,649 | 2,265 | 101 |
| Rust core and alloc | 12 | 995 | 950 | 12 |
| Total | 33 | 3,644 | 3,215 | 113 |

The only masked fields are object PC32, PLT32 and GOTPCREL displacements. A PC-relative load preceding an immediate comparison predicate carries addend −5. The trailing predicate stays unmasked. All other addends are −4. Non-operand mutations fail comparison, and a displacement mutation has to change the independently decoded destination. Raw-equal helpers have no masks. Each JSON record carries the full raw offset list for aligned cases. Matching instructions do not prove the original Rust type names or the complete link.

The slow duration formatter at `0x5615f60` inlines floating-point formatting, producing 575 bytes. The same candidate is retained as an unequal result against `0x2772a90`. [duration.rs](duration.rs) keeps the borrowed floating-point formatter addressable. It produces the 296-byte live body and both calls to the 127-byte formatter at `0x24a7ad0`. [live.json](live.json) supersedes that one negative and supplies the corresponding bound wrapper at `0x2600490`. The latter address counts once. The shared decimal and hex tables, float constants and relevant format strings are checked as data. The auxiliary pretty-print table at `0x64078f8` still has three unresolved method bindings.

The 514-byte local list formatter differs from the two 205-byte native bodies at `0x22f3b70` and `0x5b08870`. Their existing Rust core registrations remain intact. The wrapper comparisons do not close those local callee differences. Earlier registrations also own the reused integer formatters, string display reference, tail cleanup, byte writer and floating-point helper. No repeated ranges contribute extra bytes.

[The earlier cross-reference snapshot](../RE-009-node115-abci-hash-batch-identity/linked-original.tsv) recorded the action weight at `0x36c5a80` as an unequal extent. Its [updated comparison](../RE-010-node115-action-weight-dispatch/README.md) changed the status of six calls. The [refreshed snapshot](../RE-009-node115-abci-hash-batch-identity/linked.tsv) retains the same 824 effective addresses and 2,883 operand references. The earlier packet still has its original 114-body source scope.

At registration the component has 135 qualified first-party windows totaling 33,641 bytes. The source-location slice remains 16 of 41 qualified. The 25 unqualified FDEs span 79,529 bytes, including the filter. The probe's file-check and warning stubs do not reconstruct logging configuration, the warning implementation, or the original caller Location. Whole execution and state identity, including callee, data and link closure, remains open. Compiler choices describe the local reproduction. The original build provenance remains incomplete.

## Reproduce

From the repository root with Python 3.14, Capstone 5.0.7, rustc 1.95.0 for x86-64 Linux and cached locked Cargo dependencies. The duration and value probes use ThinLTO and one codegen unit. The checkpoint build retains its separate dependency profile and requests one unit for the probe. Run the filter build before the paired builds, which check the same retained objects.

```sh
p=research/work-items/RE-009-node115-abci-evm-filter-identity
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
python3 -B "$p/proof.py"
python3 -B "$p/guards.py"
python3 -B "$p/paired.py"
python3 -B research/work-items/RE-009-node115-abci-hash-batch-identity/links.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-abci/Cargo.toml
cargo clippy --locked --offline --no-deps --all-targets --manifest-path src/node115-abci/Cargo.toml -- -D warnings
rustfmt --edition 2024 --check src/node115-abci/src/engine.rs src/node115-abci/tests/evm_checkpoint_filter.rs
make verify test catalogue-check
make reproduce
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

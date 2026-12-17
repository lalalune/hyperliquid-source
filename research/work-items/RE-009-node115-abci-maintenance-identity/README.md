# RE-009 · EVM maintenance task and owned checkpoint collector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with workspace changes.
The question was whether independent Rust can reproduce both complete functions, including the cleanup code, from the 23 open entries in the [41 diagnostic functions](../RE-009-node115-abci-checkpoint-execution/ranges.tsv).

| Function | #115 half-open FDE | Instructions | Bytes equal before relocation | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| Maintenance dispatcher | `0x4d98c40..0x4d98f80` | 185 | 683 / 832 | 680 / 680 | 38 |
| In-place checkpoint collector | `0x3d5dca0..0x3d5dfb0` | 180 | 712 / 784 | 708 / 708 | 19 |

Both are relocation-qualified first-party windows. The diagnostic subset moves from 18 to 20 of 41 and from 10,193 to 11,809 bytes. The remaining 21 cover 77,421 bytes. The overall ABCI first-party registry contains 139 windows and 35,749 bytes at capture. These are scoped counts. No full-module or node acceptance gate is advanced.

## Observed behavior and reconstruction

* The dispatcher takes the daily edge through `0x1629690`, `0x1629fb0`, and `0x16290d0` with zero offset and a minus-one date adjustment. Two failed conversions have distinct panic strings and source locations at `mod.rs:579:14` and `mod.rs:2061:38`. The probe models the previous UTC date with chrono 0.4.38. The archive call at `0x4d98cab` targets `0x38c40f0`.
* Success checks the once state at `0x64f01d8` before releasing the owned vector. The cold path supplies the base at `0x64f01c0`, with initializer pointer `0x1568de0`, and the table at `0x63fe250`. The state is at base +24. The error edge formats the archive failure at `engine.rs:332:25` and drops the error. Both edges reach `0x38c56f0` at `0x4d98e7d`. A nonzero result is handed to `0x1564120`. The precise meaning of this operation and the lazy value remains open.
* The other branch passes 100 to `0x38c51f0` and reports a prune failure at `engine.rs:339:17`. Both paths release the task's reference. The normal and unwind slow releases share `0x457c3f0`. The nested unwind sites at `0x4d98f53` and `0x4d98f7a` both lead to `0x1680cab`.
* [The engine implementation](../../../src/node115-abci/src/engine/maintenance.rs) owns the task separately from the borrowed operations. [Tests](../../../src/node115-abci/tests/evm_maintenance.rs) check the reference lifetime, success and failure ordering, warning paths, retention limit and an initializer panic. The probe uses the same dispatcher. The callback trait names are local interpretations. The concrete path, map payload, clock wrappers, logging options, lazy contents and error types in the boundary crate are ABI models. Neither those callees nor the archive creator are claimed as matches here.
* The collector consults the deletion marker before checking height. A marker retains the row regardless of limits. Unmarked rows below the minimum warn through `engine.rs:557:17`. The retained range is bounded below inclusively and by both an exclusive upper limit and an inclusive maximum. [The previous packet](../RE-009-node115-abci-evm-filter-identity/README.md) documents the native branch destinations, formatting, writer table and drop functions. Its 765-byte negative is preserved. The new probe uses the [same row type](../../../src/node115-abci/src/engine/evm_checkpoint.rs) and spells the comparisons directly in the iterator closure. Only the emitted collector is compared. The count and drain functions retain neighboring row operations for code generation. They are excluded from coverage.
* With one codegen unit the collector measured 781 bytes and lacked the result pointer move. Another split build retained two extra cleanup calls, reaching 796 bytes. Keeping the adjacent operations in the split build reproduced the 784-byte body. The dispatcher with a single scope measured 826 bytes. The scripts recheck the 781 and 826 negatives. No trimming, instruction replacement, or native code injection is used.

## Offline reproduction

Run from the repository root with the cached locked crates, Python with Capstone 5.0.7 and rustc 1.95.0. All output directories below are disposable. No captured executable is launched.

```sh
p=research/work-items/RE-009-node115-abci-maintenance-identity
python3 -B "$p/dispatch.py" --out work/abci-maintenance-check
python3 -B "$p/collector.py" --out work/abci-maintenance-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two scripts record the build flags. Only the local dispatcher boundary library uses the compiler's unstable generic-sharing option via crate-scoped `RUSTC_BOOTSTRAP=bridge`. The collector uses two codegen units, ThinLTO, explicit import and inline thresholds and disabled common-instruction hoisting. These are reproducible experimental profiles. The original build flags and exact dependency provenance are unknown.

The scripts reuse the previous static ELF reader, require the pinned digest, look up actual .text FDEs and their index pointers, and require whole x86-64 ET_REL STT_FUNC sections. The two binary files contain the original local object bytes. Both JSON files record raw differences, source offsets, lengths, hashes, RELA records and links. Only four-byte compiler PC32, PLT32 and GOTPCREL displacements at exactly the decoded native external operand offsets are excluded. The usual addend is -4. The two +20 references address the once word at +24. Opcodes, internal branches, constants, stack offsets and padding inside each body remain compared. Each audit changes an opcode and a linked displacement separately to exercise rejection and independent destination readback.

The native constants and archive, prune and straggler format strings are checked byte for byte. Source locations differ in the local probes. The destination records bind observed addresses to inferred roles, including helper FDE digests where present. Unresolved data identity, indirect error destructors, entire vtables, other functions, final linkage and whole-ELF identity remain outside these two comparisons. See [offline.log](offline.log) for the local checks and failures.

# RE-009 · EVM maintenance, checkpoint selection and restore-height verification

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with workspace changes.
The question was whether independent Rust can reproduce three complete functions, including the cleanup code, from the 23 open entries in the [41 diagnostic functions](../RE-009-node115-abci-checkpoint-execution/ranges.tsv).

| Function | #115 half-open FDE | Instructions | Bytes equal before relocation | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| Maintenance dispatcher | `0x4d98c40..0x4d98f80` | 185 | 683 / 832 | 680 / 680 | 38 |
| In-place checkpoint collector | `0x3d5dca0..0x3d5dfb0` | 180 | 712 / 784 | 708 / 708 | 19 |
| Restore-height check and initialization | `0x3c12800..0x3c12af5` | 182 | 630 / 757 | 625 / 625 | 33 |

All three are relocation-qualified first-party windows. The diagnostic subset moves from 18 to 21 of 41 and from 10,193 to 12,566 bytes. The remaining 20 cover 76,664 bytes. The overall ABCI first-party registry contains 140 windows and 36,506 bytes at capture. These are scoped counts. No full-module or node acceptance gate is advanced.

## Observed behavior and reconstruction

* The dispatcher takes the daily edge through `0x1629690`, `0x1629fb0`, and `0x16290d0` with zero offset and a minus-one date adjustment. Two failed conversions have distinct panic strings and source locations at `mod.rs:579:14` and `mod.rs:2061:38`. The probe models the previous UTC date with chrono 0.4.38. The archive call at `0x4d98cab` targets `0x38c40f0`.
* Success checks the once state at `0x64f01d8` before releasing the owned vector. The cold path supplies the base at `0x64f01c0`, with initializer pointer `0x1568de0`, and the table at `0x63fe250`. The state is at base +24. The error edge formats the archive failure at `engine.rs:332:25` and drops the error. Both edges reach `0x38c56f0` at `0x4d98e7d`. A nonzero result is handed to `0x1564120`. The precise meaning of this operation and the lazy value remains open.
* The other branch passes 100 to `0x38c51f0` and reports a prune failure at `engine.rs:339:17`. Both paths release the task's reference. The normal and unwind slow releases share `0x457c3f0`. The nested unwind sites at `0x4d98f53` and `0x4d98f7a` both lead to `0x1680cab`.
* [The engine implementation](../../../src/node115-abci/src/engine/maintenance.rs) owns the task separately from the borrowed operations. [Tests](../../../src/node115-abci/tests/evm_maintenance.rs) check the reference lifetime, success and failure ordering, warning paths, retention limit and an initializer panic. The probe uses the same dispatcher. The callback trait names are local interpretations. The concrete path, map payload, clock wrappers, logging options, lazy contents and error types in the boundary crate are ABI models. Neither those callees nor the archive creator are claimed as matches here.
* The collector consults the deletion marker before checking height. A marker retains the row regardless of limits. Unmarked rows below the minimum warn through `engine.rs:557:17`. The retained range is bounded below inclusively and by both an exclusive upper limit and an inclusive maximum. [The previous packet](../RE-009-node115-abci-evm-filter-identity/README.md) documents the native branch destinations, formatting, writer table and drop functions. Its 765-byte negative is preserved. The new probe uses the [same row type](../../../src/node115-abci/src/engine/evm_checkpoint.rs) and spells the comparisons directly in the iterator closure. Only the emitted collector is compared. The count and drain functions retain neighboring row operations for code generation. They are excluded from coverage.
* With one codegen unit the collector measured 781 bytes and lacked the result pointer move. Another split build retained two extra cleanup calls, reaching 796 bytes. Keeping the adjacent operations in the split build reproduced the 784-byte body. The dispatcher with a single scope measured 826 bytes. The scripts recheck the 781 and 826 negatives. No trimming, instruction replacement, or native code injection is used.

## Restore verifier

At `0x3c12822` the requested height is read from +0x18 before the 24-byte directory move. The call to `0x4468c20` unwraps at `state.rs:76:77`. The path slice at `0x6476768` contains the one component `abci_state`. The loader at `0x3c13520` has its own error site at `state.rs:79:100`. A comparison against the loaded +0x28 branches to the assertion at `state.rs:82:21` before any success stores. Moving the directory first produces another 757-byte object with 33 relocations that fails outside those fields.

[restore.rs](restore.rs) stores the verified height at +0x10 and saturating-increments +0x18. It copies +0x30 to +0x20 and +0xdf0, clears the word at +0x10e8 and updates the subobject at +0xd88. It reloads +0x30 for +0xef8 before the call on +0xed8. The last call takes +0x40c0. The two zero halfwords at +0x3e28 and +0x3ee0 and byte 2 at +0x39b0 follow it. These observations concern the native restore path. The existing Rust post-restore image reader accepts an already initialized image.

[state_boundary.rs](state_boundary.rs) models the 0x42c8 allocation with opaque gaps. Only the caller body is credited. The selector, path builder, decoder, subobject helpers, config payload, once value and destructor implementations remain probe boundaries. No checkpoint is loaded by the comparison. No address in this packet establishes the layout of an entire production state type.

## Offline reproduction

Run from the repository root with the cached locked crates, Python with Capstone 5.0.7 and rustc 1.95.0. All output directories below are disposable. No captured executable is launched.

```sh
p=research/work-items/RE-009-node115-abci-maintenance-identity
python3 -B "$p/dispatch.py" --out work/abci-maintenance-check
python3 -B "$p/collector.py" --out work/abci-maintenance-check
python3 -B "$p/restore.py" --out work/abci-maintenance-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The three scripts record the build flags. Only the local dispatcher boundary library uses the compiler's unstable generic-sharing option via crate-scoped `RUSTC_BOOTSTRAP=bridge`. The collector uses two codegen units, ThinLTO, explicit import and inline thresholds and disabled common-instruction hoisting. These are reproducible experimental profiles. The original build flags and exact dependency provenance are unknown.

The scripts reuse the previous static ELF reader, require the pinned digest, look up actual .text FDEs and their index pointers, and require whole x86-64 ET_REL STT_FUNC sections. The three binary files contain the original local object bytes. All three JSON files record raw differences, source offsets, lengths, hashes, RELA records and links. Only four-byte compiler PC32, PLT32 and GOTPCREL displacements at exactly the decoded native external operand offsets are excluded. The usual addend is -4. The +20 references address the once word at +24. Opcodes, internal branches, constants, stack offsets and padding inside each body remain compared. Each audit changes an opcode and a linked displacement separately to exercise rejection and independent destination readback.

The native constants and archive, prune and straggler format strings are checked byte for byte. Source locations differ in the local probes. The destination records bind observed addresses to inferred roles, including helper FDE digests where present. Unresolved data identity, indirect error destructors, entire vtables, other functions, final linkage and whole-ELF identity remain outside these three comparisons. See [offline.log](offline.log) for the local checks and failures.

## Uncredited comparisons

The original diagnostic labels are preserved for counting. In particular, the entries called `state_freeze_height_guard` at `0x22ed1f0`, `0x5485a60` and `0x5485f80` are snapshot publishers. Each calls the height-based path builder, obtains the `abci_state` path, runs its writer, prepares the destination at `state.rs:201:9` and calls the linked-path replacement helper. The preparation error reaches the unwrap at `state.rs:201:32`. The unsigned lower-height branches in the three apply-block functions point instead at the assertion with `exchange.rs:607:17`. [families.json](families.json) checks the separate edges, including each apply-block to root and root to publisher call. The [state source](../../../src/node115-abci/src/state.rs) now distinguishes them. See the [freeze and snapshot analysis](../RE-009-abci-freeze-snapshot-115/README.md) and [linked state analysis](../../../tools/linked_abci_state_115.py) for the prior contracts.

The same audit compares three pairs of complete native replay FDEs. It verifies that all bytes outside external references and the enumerated +0xb70 layout fields agree. The shifts are native observations only. None are allowed masks for a source comparison.

| Compact and expanded entries | Size each | External operands | Changed destinations | Layout shifts |
| --- | ---: | ---: | ---: | ---: |
| `0x54848e0` and `0x54851a0` | 2,239 | 27 | 1 | 25 |
| `0x5485a60` and `0x5485f80` | 1,311 | 42 | 1 | 0 |
| `0x5a07ec0` and `0x5a08720` | 2,140 | 67 | 3 | 9 |

[tracker.rs](tracker.rs) models the live and replay vote wrappers using the [live record contract](../RE-017-hash-signature-record-115/README.md), the [selection transition](../RE-017-node115-digest-selection-transition/README.md) and the observed replay calls. [tracker_boundary.rs](tracker_boundary.rs) supplies layout and call stand-ins. The status variants, set representation, hidden fields, timer arguments and signatures are experimental. The stubs do not implement verification or the callee algorithms. No captured code was executed. The build retains the 54-byte key pair and a 96-byte displaced entry model. The report code changes from 10 to 11 at both sites within each native pair. Apart from external operands, these are the only two changed bytes. The prior lookup, insertion and watermark or prune destinations change within each pair.

[tracker.json](tracker.json) records all native operand destinations, the report-code offsets in each pair, and every compiler relocation. The source code offsets are relative to the local function start. [tracker.bin](tracker.bin) retains all four complete compiler bodies, including cleanup. The two live objects each measure 1,256 bytes against 1,260. The two replay objects each measure 1,455 against 1,491. Register choices, copy scheduling and cleanup control flow remain different. These are failed extent checks. No truncated comparison, matched-byte claim or registry credit is made for these four functions.

```sh
p=research/work-items/RE-009-node115-abci-maintenance-identity
python3 -B "$p/families.py"
python3 -B "$p/tracker.py" --out work/abci-maintenance-check
```

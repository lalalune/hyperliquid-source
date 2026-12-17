# RE-009 — shared helpers of the 16 open ABCI functions

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [original diagnostic set](../RE-009-node115-abci-checkpoint-execution/ranges.tsv) still has 25 of 41 accepted functions. All 16 remaining callers (71,218 bytes) are open. [edges.py](edges.py) rechecks their FDEs, ends and hashes and follows 44 selected call sites across those callers and two intermediate lookups. [compiled.json](compiled.json) records the caller observations separately from 15 complete helper comparisons. Only five new first-party bodies (539 bytes) and seven new dependency bodies (1,028 bytes) enter the registry. No milestone changes.

## Findings

| Open callers | Observed behavior and reconstruction |
| --- | --- |
| Apply `2d23610`, `5a04e40`, `5a06600` | Each reads and updates a thread-local word using four calls to `150bfd0`. The paired increment saturates at all ones. The paired decrement saturates at zero. The cleanup path calls `150d9b0` through `64e0ba8` only with the active flag set and saved mode unequal to 2. |
| Restore `2ae41e0`, `2cde430` | Calls at `2ae56d3` and `2cdf7d5` reach `2a8df90` and `2c7cba0`. Each allocates 23 bytes, copies the first 16 literal bytes and overlaps the final eight at +15 to construct `publisher valid_forever`. The two 153-byte cleanup bodies release an owned buffer and optional vector of owned buffers. The layout witness does not identify the encompassing type. |
| Archive `38c40f0` | The loop at `38c4d80` reads borrowed directory pointers in eight-byte steps and calls `4468b70`. The format program at `43aa84` joins the directory and `TAR_COMPLETE` using a literal slash. The operation at `1505a50` receives the formatted slice and `fu.rs:256:23`. An error is dropped before freeing the path and continuing. A separate error-formatting branch at `38c4ec6` calls `3915cf0`. |
| End root `2d25620`, `5a07ec0`, `5a08720` | Both replay paths pass `visor_abci_state` and `engine.rs:316:46` at `5a08250` and `5a08ab0`. The 186-byte wrapper `5942b40` builds a path, passes the item and slice to `50de010`, and unwraps the result. Live cleanup checks the optional payload at `2e02160`. Replay cleanup at `5a4f110` releases two buffers. |
| Action status `22ec9b0`, `54848e0`, `54851a0` and votes `27606d0`, `2760bc0`, `5afa7f0`, `5afadd0` | All seven call `3c3d240` through `64e4f18`. Action contexts supply offsets +0xd88, +0xd88 and +0x18f8 respectively. Each vote recorder passes the input at +0x30 to that lookup, the privilege test and the epoch lookup. All three read 16 + 4 bytes. The two address scans share the 540-byte tree iterator at `37c8560`. |

[Block scope](../../../src/node115-abci/src/engine/block_depth.rs) models the contribution from block execution on the current thread. The engine uses its existing canonical u32 mode. The target saves a qword, compares the whole word on entry and checks its low dword on exit. Noncanonical high bits and contributions from other users of the same slot are outside the model. Both engine entry points release the guard before post-finalization checks. The [tests](../../../src/node115-abci/tests/block_depth.rs) cover nested execution, thread isolation and unwinding with and without the mode-2 bypass. A unit test checks both saturation limits.

The [marker pass](../../../src/node115-abci/src/engine/archive_marker.rs) takes a caller-supplied operation. It preserves literal separators, duplicates and order, and continues after an error. The probe uses this same implementation. The touch, path builder and writer call boundaries are stand-ins. No archive or state file is written by the comparison. The serializer, payload fields, host operations and all indirect dispatches remain outside this identity claim.

## Comparison and negative results

The target reader checks the pinned digest, indexed FDE and .text extent before full Capstone 5.0.7 disassembly. The source is a complete x86-64 ET_REL STT_FUNC. [bodies.bin](bodies.bin) retains the unmodified source bytes. The first-party results have 440 of 539 raw bytes equal and 432 of 432 outside the named relocation fields and rewrites. Ordinary masks cover PC32, PLT32 and GOTPCREL fields only. The two TLS functions use the checked GOTTPOFF initial-exec to local-exec linker rewrite and independently require the signed FS displacement -0x640. The TLS probe alone uses crate-scoped RUSTC_BOOTSTRAP for the initial-exec model. No stack displacement or internal branch adjustment is allowed.

The binder checks code references, slot destinations, unwind import, literals, tracking sites and error vtable slots. The probe location for the marker call is distinct from the native source location. These checks do not establish identity of every callee. Negative controls change a code byte and, for bodies with relocation fields, a masked operand. Each altered destination must fail independently of the normalized byte comparison. The two error constructors `43030c0` and `4303130` and error drop `5951260` already had registered extents and receive no additional credit.

[signers.py](signers.py) records [all seven consumers and three comparison sites](signers.json). A 20-byte field explains the reads without determining the full trailing message layout. Replacing the previous 65-byte field in the isolated vote probe produces exactly the same [four failed compiler excerpts](inputs/RE-009-node115-abci-vote-identity/transition.bin). The live attempts measure 1,262 versus 1,260 bytes. Replay measures 1,491 each with instruction differences. The two new lookup attempts have the right extents (573 and 770) but differ in register use, copy order and loop code. Their outlined step is 524 versus 540 bytes. [lookups.bin](lookups.bin) retains these failures. Exposing the standard iterator directly in [edges.rs](edges.rs) reproduces the 540-byte body. No failed body contributes bytes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Rust 1.95.0 and LLVM 22.1.2. Both builds produced identical exports. All 99 ABCI tests passed in debug and release. Clippy, scoped formatting and seven registry checks passed. The full suite reached file 53 of 1,876 before a 600-second timeout. Its inventory is incomplete.

Proof of change: The packet covers new native helper bodies and independently exercised engine behavior. The [raw comparisons](compiled.json) preserve both byte counts and operand bindings. Rebuild with the previously cached, locked maintenance probe dependencies. The signer build reuses the dependency directory created by the first command.

```sh
p=research/work-items/RE-009-node115-abci-execution-edges
python3 -B "$p/edges.py" --out work/abci-execution-edges
python3 -B "$p/signers.py" --out work/abci-execution-edges
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Redacted offline commands and results](offline.log). The captured node was never executed. Whole-program equivalence and the remaining 16 functions stay open.

## Inputs for a separate replay

The signer probe uses [the original vote inputs](inputs/RE-009-node115-abci-vote-identity/) and [tracker stubs](inputs/RE-009-node115-abci-maintenance-identity/) from commit `aa3f809232a9bc21b84802f8733004e7b913e34c`. All five input files retain their original hashes. The transition path in `signers.json` is relative to `inputs/`. The packet keeps all seven failed comparisons. The vote and tracker inputs confer no additional coverage.

Both scripts import the existing [maintenance helpers](../RE-009-node115-abci-maintenance-identity/dispatch.py) directly. The four retained vote records use the existing extractor's supported addends. The alternate snapshot probe and publication implementation are unnecessary. The Linux build and suite results above refer to the original comparison.

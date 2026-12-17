# RE-009 #3910 · Storage · Core open cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent 73554a0fc5dfef8d45202e6e06b6f009c626c443. Worker part-storage-03.

## Question and observations

Which resources does the core open still own if a call unwinds between
retention and plain open? The direct call at 0x543e63e reaches 0x57c6530.
The indexed FDE at 0x1376ac8 agrees with the signed PC-relative fields
in the ELF, covering [0x57c6530,0x57c70b4). Its LSDA at 0x3cd9d8 has
36 call-site rows. Six action-zero rows give these entries into the cleanup
graph. The [log](offline.log) includes raw call bytes, ranges, resolved
destinations and disassembly of the visited cleanup instructions.

| Call | Pad | Inferred operation | First work |
|---|---|---|---|
| 57c683b | 57c6fa5 | Collect retained options | Skip the unfinished vector and drop descriptors |
| 57c684e | 57c6fa0 | Convert path | Drop retained vector |
| 57c686c | 57c6f8b | Build C string | Test signed capacity at rsp+f0 |
| 57c68f1 | 57c6f0e | Format NUL error | Free input at rsp+a8 if rsp+a0 is nonzero, then test path capacity |
| 57c6978 | 57c6fe3 | Create directory | Clear byte zero through rsp+8 |
| 57c69b4 | 57c6fd1 | Open default family | Call 52487b0 on rsp+128 before clearing byte zero |

All offsets are hex. The signed JLE at 57c6f99 skips the free for zero
and high-bit capacities. The C string store at 57c6feb precedes the zero
size check at 57c6fee. These releases converge at 57c7008 (rsp+60),
then 57c7012 (rsp+148). After that, options destruction, record drop,
cache decrement, block drop and directory decrement precede the resume
call. BPL is set to one on this path. The two last-reference calls depend
on the respective decrement reaching zero.

## Reconstruction and limits

The [Rust model](../../../src/node115-owned-db-open/core-unwind/src/lib.rs)
emits ordered events. It reuses the parent crate's OpenCall cleanup for
the common suffix. Existing retention, resources, family and lifecycle
units model handles and successful ownership. Cache control models native
counts. The original unwind unit covers the EVM open. Both that unit and
the crate root are pinned by the budget packet, so the new no_std crate
uses a locked local path dependency. An initial in-place extension failed
make verify on the unwind.rs digest and was reverted. Checkpoint planning
and restore-copy are separate crates outside this call path.

Names are inferred from argument flow and the
[shared helpers](../RE-009-node115-core-open-helpers/README.md) and
[plain open](../RE-009-node115-owned-native-open/README.md) findings.
The temporary at rsp+128 remains opaque. The verifier walks static branches
with symbolic pointers, resolves relative relocations and treats helper
calls as events. It assumes cleanup returns normally, with no second unwind.
It neither proves these calls throw nor reconstructs the callees here.
Extreme sizes and zero-sized C strings probe branch behavior without
claiming valid allocations. No target execution, byte match, normalization,
new registerable window or gate change. The 2,948-byte caller remains open.

## Evidence

Change types: non-ui

Test results: Run from the checkout root on Linux x86-64. Cargo builds the
new crate and its parent offline in the verifier. Only the independent
Rust probe runs. The parent suite has 18 tests and the budget suite has 14.

```sh
p=research/work-items/RE-009-node115-part-storage-03-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml --target-dir work/storage03-target
python3 -m unittest tests.test_owned_db_open_budget_115
python3 "$p/verify.py" >work/s03.recheck
cmp work/s03.recheck "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 42 Rust traces compared against four combinations of
last-reference branches give 168 agreements. Replacing JLE with JE in a
private copy of the decoded input at 0x57c6f99 produces 12 disagreements
in the non-last case, including an erroneous free for 2^63.

Runtime logs: [Offline comparison and corruption control](offline.log).

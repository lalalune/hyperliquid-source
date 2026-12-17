# RE-009 #3923 · Decode before materializing ABCI checkpoint state

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component abci. Source base 5f654c077e40aeffc077e73d88bd349e59e6fe55.
Can a failed path decode reach the builder or consume its inputs early?

## Evidence

Change types: non-ui

Proof of change: Previously RestoreRuntime::load_state owned both inputs even
during decode. The test callback manually released both before checking for
failure. The library now retains them through decode, releases context then
checkpoint on failure, and moves both to materialization only on success.
The trait now requires Decoded, decode_checkpoint and materialize. The only
in-tree runtime in src/node115-abci/tests/state_restore_verify.rs was migrated
with src/node115-abci/src/state/restore.rs.

Runtime logs: offline.log records static bytes, resolved transfers and Rust
traces. The recorded FDEs use ELF VAs (.text file offset = VA minus 4096).
The restore call at 0x3c128a2 resolves through 0x64e9628 to 0x3c13520.
After 0x422e410, tag one falls through at 0x3c1353f. The context in r14
has conditional buffer release and +24 drop glue before the conditional
release via rbx. The landing pad at 0x3c135dc also drops context first.
Other tags branch to 0x3c13587, moving 32 and 48 bytes to adjacent slots.
The builder call at 0x3c135c2 resolves to 0x3c13610 and the caller clears
eax unconditionally after return. The builder calls 0x3c2e860, allocates
and copies 0x42c8 bytes, then releases the 0x27a8 input on normal return.
See RE-016-state-load-chain-115 and RE-016-path-loader-115 for prior mapping.

Test results: Run from repository root with the existing #115 FDE index.
Both Rust profiles passed six tests each, including error return and panic
cleanup traces. Three independent bit changes to the compared tag, branch
sense and direct call displacement were rejected. Full locked ABCI debug
suite passed 98 tests. The earlier ordered-resets packet records five
tests at its revision, before adding the sixth test here.

    p=research/work-items/RE-009-i3923-state-restore-height-verify/decode-before-materialize
    python3 "$p/replay.py" > work/loader.log
    diff -u "$p/offline.log" work/loader.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml

Result models valid success and error payloads. Invalid native discriminants,
internal context fields, exact allocator timing, layouts and materializer
internals remain outside this ownership claim. No captured execution, compiled
comparison, normalization, new window or gate requested. Next recover the
tag-9 resolved extension dispatch within 0x422e410 in the Rust decoder.

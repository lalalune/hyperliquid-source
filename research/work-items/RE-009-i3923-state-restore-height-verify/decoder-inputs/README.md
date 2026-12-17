# RE-009 #3923 · ABCI checkpoint reader to decoder handoff

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component abci. Working base 2cceaa90f1691afb9a460e527a6cb82f0d11d3f0.

Change types: non-ui

Proof of change: Previously the format callback performed both reading
and decoding. In src/node115-abci/src/state/restore.rs the library now
short-circuits failed reads, owns the successful buffer, initializes the
selected decoder record and limits both borrows to decoding. The only
in-tree RestoreRuntime (tests/state_restore_verify.rs) now supplies bytes
and consumes the decoder input separately.

Runtime logs: offline.log contains the ELF VA bytes and static comparisons.
The loader FDE 0x422e410..0x422e72c called at 0x3c13536 tests overflow
on negating the first load word at 0x422e587 and 0x422e5c1. The unique
overflow input 0x8000000000000000 reaches 0x422ecc0 or 0x422eb70.
On success the Rmp call at 0x422e6aa receives two identical spans,
1/32/0 at +32/+34/+36 and zero in edx. The fallback call at 0x422e62e
receives the spans separated by 16 zero bytes. At 0x422e669 the shared
nonzero capacity release uses the original second and first words.
Names describe initial offsets only. Rust models load failure as Err,
with native wrapper conversion left to the reader.

Test results: Run from repository root using GNU objdump 2.42 and the
Python and Rust versions in offline.log. The ABCI workspace lock is unchanged.

    d=research/work-items/RE-009-i3923-state-restore-height-verify/decoder-inputs
    python3 "$d/replay.py" > work/decoder-inputs.log
    diff -u "$d/offline.log" work/decoder-inputs.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
    cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify

102 debug tests and 10 release restore tests passed. At opt levels 0 and 3
14/14 rows matched the RE-016 static instruction evaluator with stub loaders
and decoders. Pointer identity is checked relative to each original buffer.
Cases include both failed reads and lengths 0, 1, 31, 32, 33 and 4096.
Inverting either overflow branch changed seven rows each. Mutating either
Rmp initializer changed six rows each. No captured execution, compiled
comparison, native layout or allocator equivalence, registration or gate.
Next resolve the Rmp decoder's return tag and error payload conversion
at 0x422e6af..0x422e6eb.

# RE-009 #3923 ABCI decoder diagnostics and disposal

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 31789b3c3de9c753797ee597c3144503a456f5bf.

## Evidence

Change types: non-ui

Proof of change: The previous decode_error hook owned the whole conversion.
src/node115-abci/src/state/restore.rs now composes the diagnostic and
orders both cleanup stages even on unwind. tests/state_restore_verify.rs
exercises restore, detail panic and nested destructor panic.

Runtime logs: offline.log has GNU objdump 2.42 ELF VA disassembly for all
four FDEs, signed jump tables and resolved slots, cleanup helper traces,
then input | target | Rust. See ../decoder-returns/offline.log for the
calls at 0x422e6e6 and 0x422e644. At 0x422eac0 and 0x422ebf0 the first
argument of each template is the cloned path with formatter 0x41d5360.
The second uses 0x5c3ee30 on the Rmp record or 0x5c54b60 on the address
of the fallback handle. The template bytes at 0x438861 and 0x434554
supply the prefixes and separator. These identify the error labels only.

After 0x43034f0, Rmp byte tags 0/1 select 0x4232440 at record+8,
5/6 release word two with nonzero size in word one, others skip.
The fallback instead reads a full word from its handle. One selects
the nested helper at +8, zero uses pointer +8 with nonzero size +16.
The outer 40 bytes are released last, including at 0x422ec81 on the
exceptional path. The separate cleanup helpers reached at 0x422eb50
and 0x422eca2 agree on all 34 rows. The Rust guards model that ordering.

Test results: From repository root with unchanged ABCI Cargo.lock and
tool versions recorded in offline.log.

    d=research/work-items/RE-009-i3923-state-restore-height-verify/decoder-diagnostics
    python3 "$d/replay.py" > work/decoder-diagnostics.log
    diff -u "$d/offline.log" work/decoder-diagnostics.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
    cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify
    make verify catalogue-check

104 debug and 12 release restore tests passed. Verify passed. On the
working base catalogue-check reported "Stale catalogue: README.md; run
make catalogue" with no changes to shared files. Both Rust opt levels
matched 34/34 RE-016 static evaluator traces. Mutating the table bound,
zero-size branch, fallback discriminator and outer size changed 3, 6,
4 and 10 rows. The initial bound mutation 6 to 7 exceeded the table
and stopped evaluation at an unmapped read (0x37). Replay uses 6 to 4
to compare defined table destinations. Inputs are synthetic handles,
including control tags beyond the known variants. Formatter details,
error allocation, nested destructors and deallocator are stubbed.
No captured execution, LSDA proof, byte comparison, mask, registration
or gate. Next inspect 0x4232440 for nested ownership behavior.

# RE-009 #3923 ABCI nested checkpoint error ownership

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 3b08f94edc510ff740147ed172c07c7d4d859c4a.

## Evidence

Change types: non-ui

Proof of change: Previously the nested hook in the panic test threw immediately
and only the 40-byte fallback was released. The storage-backed implementation
in src/node115-abci/src/state/restore.rs now drops data then frees the payload
when nonempty, its 24-byte owner and finally the fallback. The test observes
all three releases even when the destructor throws. Implementations opt into
this via dispose_nested in drop_nested to keep opaque diagnostics usable.

Runtime logs: offline.log records the ELF VA FDE [0x4232440,0x4232511),
caller edges at 0x422eb20 and 0x422ec61 and the resolved deallocation slot.
Only low bits 01 select the object at word minus one. Its first two words
point to data and a table. The optional first entry receives data even for
zero size. The next entries are inferred size and alignment. For nonzero
size, EDX gets the trailing zero count if alignment exceeds size or 16.
Assumes immutable metadata, valid alignment and nonthrowing releases.
The existing node115-w20-unattributed-b-4232440 dependency record covers
the code window. No registration, normalization, native execution or gate.

Test results: Run from repository root with GNU objdump 2.42 and Python
and rustc versions in the log. ABCI Cargo.lock unchanged.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/nested-ownership
    python3 $P/replay.py >work/mab-nested.log
    cmp $P/offline.log work/mab-nested.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify --manifest-path src/node115-abci/Cargo.toml
    make verify
    make catalogue-check

104 debug and 12 release restore tests passed. Base verify failed on
src/node115-risk-candidate-scan/lib.rs packet hash and catalogue-check on stale
README.md. No shared files changed. Log columns are kind (0/1 Rmp or 2
fallback), tagged word, destructor, size, alignment, panic | target | Rust.
Both builds matched 189/189. Mutating mask, alignment threshold, normal
and exceptional object sizes changed 42/168, 6/189, 42/189 and 21/189.
Mask control excludes forced unwinds since it removes the callback.

The RE-016 evaluator models normal calls with synthetic storage, formatter,
destructor and allocator stubs. For 21 throws replay enters 0x42324ca
manually and restores caller R14 at 0x422ec81. Initially setting RBX instead
produced free:16384:40:0 versus free:8192:40:0. The load at 0x422ec89
selects R14. No LSDA or actual unwinder validation. Next inspect Rmp detail
formatting at 0x5c3ee30.

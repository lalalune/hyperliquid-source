# RE-009 #3923 ABCI checkpoint Rmp diagnostic dispatch

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
working base a9b8bf778d7728ff2b9dae6e297682a410db9993.

## Evidence

Change types: non-ui

Proof of change: The restore test previously supplied loader_err as the
entire detail for [8,11,22,33]. It now uses DecoderError::rmp_detail in
src/node115-abci/src/state/restore.rs and checks the full path diagnostic
ending in depth limit exceeded. DecoderDiagnostics still supplies the hook
so callers can provide rendering for unresolved handles.

Runtime logs: offline.log includes GNU objdump 2.42 disassembly with bytes
and ELF VA FDEs. The adapter at 0x422eae0 reads 0x64e0a40 (also recorded
in ../decoder-diagnostics). At 0x5c3ee30..0x5c3eff6 a byte selects signed
offsets relative to 0x944260. Tags 0/1 forward +8 via 0x5c3ed30. Two
passes +1 to the marker formatter. Three and eight tail-write literals.
Four copies a dword at +4. Five uses 0x5c3ee10 on +8 while six writes
directly. Both consume handle and length at +16/+24. Seven uses
0x5c3ed40 on +8, tests byte +16 against one and only then includes byte
+17 before the qword at +8. No bounds check was observed. Returning None
for other tags and fallback records is an offline API guard.

Test results: From repository root, Python and rustc versions in log.
Existing ABCI Cargo.lock unchanged.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/rmp-detail
    python3 $P/replay.py >work/mab-detail.log
    cmp $P/offline.log work/mab-detail.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify --manifest-path src/node115-abci/Cargo.toml
    make verify
    make catalogue-check

105 debug and 13 release restore passed. Both make checks passed on base.
Each row shows four synthetic words | static target | Rust. Both builds
matched 54/54. Bit flips to the dword displacement, UTF-8 discriminator,
text offset and depth message length changed 6, 5, 6 and 6 rows.
The RE-016 evaluator follows target dispatch and the three nested adapters.
The template writer parses literal runs and argument slots. Unsigned
decimal display is inferred from helper prefixes and digit data. IO,
marker and text use symbolic renderers (two marker bytes are a fixture
view, no claim both are consumed for every variant). No native execution,
writer failure comparison, full decoder validation or identity gate.
No relocation masks or new registration. See RE-009-node115-stored-archive-errors
for an earlier compiled comparison. Next resolve marker display at 0x5c3e4f0.

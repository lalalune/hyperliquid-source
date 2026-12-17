# RE-009 #3923 ABCI inline I/O kinds in checkpoint errors

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 48a8f7dddf86499d3fc654e5899d9e4daa64442b. MIT reconstruction.

## Evidence

Change types: non-ui

Proof of change: With probe.rs input 1 158913789955 0 0 the base
checkpoint_detail delegated to IO(158913789955). The same probe now
reports unexpected end of file after the data prefix. The lower-level
rmp_detail override remains available.

Runtime logs: offline.log gives ELF VA disassembly, tables and
stage | word | observed | Rust. Per ../rmp-detail both stage formatters
take +8 through the 0x5c3ed30 shim. The static interpreter follows its
indirect jump through 0x64df4b0 to 0x5ca84b0, table 0x948ca0 slot 3,
then reads the actual arguments at the format call. We model the
single string substitution and outer prefixes. The high dword indexes
42 lengths and signed offsets. Index 42 would overlap the next table.
Blank rows are offline guards only, never interpreted as native output.

Test results: Run from repository root with GNU objdump 2.42, Python
and Rust versions in log, existing Cargo.lock.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/io-kind
    python3 $P/replay.py >work/io-check
    cmp work/io-check $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cd src/node115-abci
    cargo +1.95.0 test --locked --offline
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify

107 debug and 15 release restore passed on working base. Both probe
builds match 168 valid rows and reject eight malformed rows. Shift
and conditional move flips disturb 82 and 84 of 84 inner cases.
make verify passed on base. make catalogue-check reported stale
README.md outside this change. No masks or new registrations.
0x5ca84b0 already has rust-std coverage. No captured execution,
formatter failure, OS message, pointer resolution or gate claim.
Next isolate signed OS codes and their message boundary.

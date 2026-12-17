# RE-009 #3923 ABCI checkpoint custom Display dispatch

Target Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base bb7b94d85211ee37e68e5f81cac51193f510709d. MIT implementation
in src/node115-abci/src/state/restore.rs.

## Evidence

Change types: non-ui

Proof of change: For Rmp([0,20481,0,0]) the old OS-aware entry handed
the tagged word 20481 to a generic callback. With the first fixture,
checkpoint_detail_from_snapshot selects function 0x15e7b40 and receiver
24576. The callback now only supplies the custom Display result. The
entry also connects the existing static, OS, kind, marker and direct
text paths. Lookup failure and failed custom formatting return None
under fixture policy. This is separate from nested destruction.

Runtime logs: offline.log gives Linux ELF VAs, FDE bounds, objdump
2.42 Intel disassembly, raw and relocated table words, target trace
and Rust output pairs. See ../static-display for the two caller xrefs,
shim and writer. Starting at 0x5c3ed30 the offline interpreter follows
slot one of 0x948ca0 to 0x5ca8624. The receiver and table are loaded
at tagged offsets -1 and +7. The tail jump at 0x5ca8642 preserves RSI
and selects table +32. Each of four relocated adapters loads a slice
from payload +8/+16 then reaches 0x167fa70 via 0x64df720. With default
flags we stop at the synthetic writer and inspect bytes and receiver.
The Rust probe models those adapters using the fixture payload and
compares both dispatch arguments and prefixed output. The table links
and adapter bodies are observed. Object construction, table selection
by a real checkpoint producer and writer success are assumptions.

Test results: From root with existing Cargo.lock, versions in log.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/custom-display
    python3 $P/replay.py >work/ab-recheck
    cmp work/ab-recheck $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    for s in static-display os-message io-kind; do
        python3 $P/../$s/replay.py >work/ab-reg
        cmp work/ab-reg $P/../$s/offline.log
    done
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

64/64 per opt level across four tables, two address pairs, four
payloads and two stages. Each displacement mutation changes 32/32
transfers before stage prefixing. Debug 115 and release restore 18
passed including short table, short object and failed callback.
Earlier three logs unchanged. Shared catalogue README.md stale on
initial check. No captured execution, masks, compiled match, registration
or gate requested. Next identify which read failure producers actually
reach the checkpoint Rmp return path and which descriptors they use.

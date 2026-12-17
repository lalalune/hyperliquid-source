# RE-012 #3921 — reader snapshot to abstraction responses

Component info-api. Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 51a425909d25ad54b5d73da7a89b5a727dabd8ee. Independent Rust in src/info-api/src/{handler.rs,position.rs,position/cache.rs}, current hashes in offline.log. Cargo locks unchanged.

## Evidence

Change types: non-ui
Runtime logs: [base](before.log), [FDEs, bytes and comparison](offline.log), [regressions](tests.log), [historical mismatch and catalogue](historical.log).
Proof of change: cases.rs could only use manually seeded modes before. It now projects raw reader bytes into both handle_post paths via AbstractionState::from_reader.

ELF VAs, text file offset VA minus 4096. Replays adjacent abstraction-queries for both request chains, flag comparisons, relocated constructor, response table and literals. The +0xb00 load at 0x2a50440 and 0x2a43224 supplies state to 0x2a8a600. Count at +0x14e8 selects empty, singleton or indexed lookup. The singleton compares 16+4 bytes at row +72. The indexed path calls 0x2b6e540 and 0x26fe6d0 with 96-byte rows, then adds eight before the caller reads +60. The shared position lookup supplies this optional byte. Even hits require a valid default guard. For pristine relocated guard 3 the new projection assumes successful initialization and uses the zero low byte from 0x3d1e790. The position caller retains its prior explicit initialization stop.

## Reproduce

Repository root, work/ present. Rust and Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7. Only independent Rust executes.

    d=research/work-items/RE-012-i3921-info-api-reference-placements
    q=$d/abstraction-state
    bash "$q/before.sh" | diff - "$q/before.log"
    bash "$q/test.sh" | diff - "$q/offline.log"
    bash "$d/position-accounts/tests.sh" position-zero-fold/replay
    make verify catalogue-check

1472/1472 in each profile, including 896 HTTP pairs and 576 local stops. Reuses 1024 position-miss-index synthetic tables with known collision placements, changing tags, flags and guard inputs. Adds 448 empty, singleton, key mutation, null pointer, invalid mode and guard controls. Per-profile comparison also replays 840 direct requests against the target-derived scalar table.

The older position-miss-index/replay.py expects GroupModeTwo on case 4. The newer position-zero-fold regression already models that continuation. Its 2082 cases pass at both optimization levels with the prior result digest. Original negatives preserved. Shared README.md catalogue check failed on the working base.

Scope limited to supplied users and stable immutable snapshots. No synchronization, writeback, production state ingestion, invalid-input target error, compiled placement, mask or full gate claimed. Next resolve the clear aggregate branch at 0x2c659cb.

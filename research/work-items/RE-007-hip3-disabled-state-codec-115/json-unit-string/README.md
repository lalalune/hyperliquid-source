# RE-010 #3920 HIP-3 unexpected JSON string continuation

DEX registry disabled-state codec. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 37c0823d84a5cc8d271657781633af036a6c99c7 plus accompanying
src/lib.rs and tests/diagnostic.rs. Change types: non-ui.

## Reproduce from root at this commit

    c=src/node115-hip3-disabled-state-codec
    d=research/work-items/RE-007-hip3-disabled-state-codec-115
    p=$d/json-unit-string
    cargo test --locked --offline --manifest-path $c/Cargo.toml
    cargo clippy --locked --offline --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/diagnostic.rs $p/probe.rs
    python3 $p/replay.py | cmp - $p/offline.txt
    for item in json-strict-unicode json-enum-reader json-unit-diagnostic; do python3 $d/$item/replay.py; done

Python 3.12, Capstone 5.0.7 and Rust 1.95.0. Uses the adjacent
json-key-escapes and json-unit-value replays and existing crate lock.
Only independent offline Rust probes execute.

## Evidence

Runtime logs: offline.txt contains full FDE disassembly and bytes,
ELF relative record and comparison results. ELF VA 0x1d770e0 and
0x3ef2bc0 read slot 0x64e08f8 after advancing over the quote and
clearing scratch length. Its relative addend resolves to 0x5c56b60.
Result 2 bypasses the tag 5 diagnostic. At 0x5c56c68 zero scratch
length selects the input span (0x5c56cf5 writes 0), otherwise
0x5c56cb9 writes 1 and the returned span uses scratch.

Proof of change: the base stopped after the quote. The new
read_json_unit_string continues StringStart with the same scanner as
keys and returns the unexpected text or positioned failure. Rust owns
scratch output to preserve its lifetime. A decoded string never counts
as a valid unit. The replay checks both call edges and compares the
shared scanner once per build, using target scan constants and escape
table, byte cursor, output bytes, storage choice and failure location.

Test results: 23 tests, formatting, Clippy, three prior replays above,
two identical logs. Per opt 0 and 3, 2458 prior key cases and 3252/3252
payload cases matched. ASCII substitutions, tails across word boundaries,
UTF-8 and escapes included. Swapping storage labels breaks 2338 cases,
leaving a control unread breaks 768. Unicode escapes tested separately
by the strict replay and a Rust surrogate pair case. No normalization,
compiled identity, allocator ABI, unwind or final error formatting claim.
No registration or gate. Next trace the number parser entries at
0x1d76380 and 0x3ef2440 for leading zero and missing magnitude.

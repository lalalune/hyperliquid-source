# RE-010 #3920 HIP-3 unexpected unit payloads

DEX registry disabled-state codec, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 07eae89cfc4516d930917ff0f297fc7abba577e7 plus accompanying lib.rs and
tests/diagnostic.rs. Change types: non-ui.

## Reproduce at this commit from root

    c=src/node115-hip3-disabled-state-codec
    p=research/work-items/RE-007-hip3-disabled-state-codec-115/json-unit-diagnostic
    cargo test --locked --offline --manifest-path $c/Cargo.toml
    cargo clippy --locked --offline --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/diagnostic.rs $p/probe.rs
    python3 $p/replay.py | cmp - $p/offline.txt

Uses the sibling json-unit-value replay helpers, Python 3.12, Capstone
5.0.7 and rustc 1.95.0. Only independent code executes.

## Evidence

Runtime logs: offline.txt includes full ELF VA FDE bytes, disassembly,
table words and outcomes. Calls at 0x1e3e8c7 and 0x3fd2857 reach
0x1d76fd0..0x1d772d7 and 0x3ef2ab0..0x3ef2db7. Both tables cover
91..123. Default entries go to +0x2a2, correcting an initial failed
assumption of +0xe0. Sequence and map store tags 10/11 without
advancing. Boolean branches write reader +40 before each comparison.
Truncation sets 5, mismatch 9, success places 0 or 256 on the stack.
The null arm is unreachable here because the caller handles n itself.

Proof of change: read_json stops on OtherType. read_json_diagnostic
continues to classify it, consume boolean attempts and expose quote
and numeric handoffs. The probe uses negative codes for expected value
(-10), string (-5), negative (-2) and positive (-1) handoffs.

Test results: 22 Rust tests, Clippy, formatting and two repeatable
replays passed. Per copy at each opt level 1028/1028 matched for
ASCII dispatch, boolean prefixes and substitutions. Leaving a bad
byte unread breaks 891 cases and swapping booleans breaks 9.
No masks or compiled comparisons. Both targets already appear in
byte-coverage. No new registration or gate. Message allocation,
position repair, numeric and string helper internals, unwinding and
ELF identity remain open. Next trace the indirect string call.

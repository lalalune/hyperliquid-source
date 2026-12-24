# RE-010 #3920 HIP-3 unit number magnitude

DEX registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 03159b0380e91b93c9d1321b18eb64b5dbfe19f3 plus this change to
src/node115-hip3-disabled-state-codec (existing Cargo.lock).
Change types: non-ui.

## Reproduce from repository root at this commit

    C=src/node115-hip3-disabled-state-codec
    P=research/work-items/RE-007-hip3-disabled-state-codec-115
    D=$P/json-unit-magnitude
    cargo test --offline --locked --manifest-path $C/Cargo.toml
    cargo clippy --offline --locked --manifest-path $C/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $C/src/lib.rs $C/tests/numeric.rs $D/probe.rs
    for i in json-unit-diagnostic json-unit-string; do python3 $P/$i/replay.py; done
    python3 $D/replay.py | cmp - $D/offline.txt

## Evidence

Runtime logs: offline.txt preserves Capstone bytes, ELF VAs, FDE ends,
source hash, tool versions and counts. Python 3.12 uses the sibling
json-unit-value reader and rustc probe harness. Only Rust probes run.

Proof of change: the base stopped at NumberStart. Calls at caller
0x1d76fd0 or 0x3ef2ab0 plus 0x25d and 0x2c5 pass zero for minus and
one otherwise. In 0x1d76380..0x1d76506 and 0x3ef2440..0x3ef25c6
the cursor store at +0x25 precedes digit validation. EOF selects 5,
invalid first and zero followed by a digit select 13 via different
calls (+0x13c vs +0x5a). Current/peek are inferred route names.
The store at +0xa4 follows the unsigned threshold tests at +0xd5
through +0xe3. read_unit_magnitude uses checked arithmetic instead,
retaining the offending digit for slot 0x64e1340. Short values
reach +0x11a. The probe enters through the real Rust disabled enum
reader and compares sign, route, payload and byte cursor.

Test results: 24 Rust tests, Clippy, formatting and both sibling replays
passed. Two identical runs, 2435/2435 per copy per opt 0 and 3 against
the static branch model. Consuming lookahead broke 574, lowering the
final digit threshold broke 260. No masks, compiled identity, error
object, long helper body or final formatting claim. Existing vendored
parse_integer coverage, no new registration or gate. Next resolve
short integer tag selection at 0x1d75ea0 and 0x3ef20f0.

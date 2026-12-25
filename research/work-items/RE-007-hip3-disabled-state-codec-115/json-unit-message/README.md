# RE-010 #3920 HIP-3 unit invalid-type messages

DEX registry, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ab5ab1cd752a69267468105365b65860bedcd530 plus this change.
Change types: non-ui.

## Reproduce

From root at this revision, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0,
existing lockfile. Only the independent Rust code runs.

    c=src/node115-hip3-disabled-state-codec
    p=research/work-items/RE-007-hip3-disabled-state-codec-115/json-unit-message
    python3 $p/replay.py | cmp - $p/offline.txt
    cargo test --locked --offline --manifest-path $c/Cargo.toml
    cargo clippy --locked --offline --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/diagnostic.rs $p/probe.rs

## Evidence

Runtime logs: offline.txt contains full selected FDE bytes and hashes,
disassembly at ELF VAs, relative addends, raw table and template bytes,
newline-delimited fixture and answer hashes and two offline builds.
The sibling json-unit-diagnostic establishes input dispatch. At
0x1e3e8b8 and 0x3fd2848 the expected vtables have +24 methods
0x26a1760 and 0x38dbd40. Both write four bytes at 0x459e48 (unit).
The two readers pass boolean words 0/256 or tags 10/11 to slot
0x64e0900. At 0x5c54bd0 the first argument copies 24 bytes and uses
0x5c55110. The second pairs the incoming data and vtable for
0x5c57950. Template 0x44f07a and aligned argument array go to
0x5c54e00, taking the low-bit-clear format path then slot 0x64e14f0.
These tags bypass the special 3 and 7 arms. Slot 0x64dfed0 reaches
0x5c4f380, whose signed table offsets select sequence, map or a boolean
template using 0x16896b0. Formatting roles inferred from these uses.

## Implementation and comparison

Proof of change: previously lib.rs stopped at classified UnitDiagnostic.
invalid_type_message now returns the complete unpositioned text for
those four outcomes. tests/diagnostic.rs covers unavailable text as well.
The probe enters the enum reader with four names, three spaces, three
tails and nine payload starts, including malformed and unfinished paths.

## Results and limitations

Test results: 31 tests, Clippy, rustfmt and repeated replay passed.
324/324 cursor and message pairs at each opt level 0 and 3. Changing
unit, true, sequence or backticks alters 144, 36, 36 or 72 rows.
No masks, compiled comparison, registration or gate. No claim about
native allocation, suffix parsing, cleanup or whole-node equivalence.
Next resolve integer display methods in the same dispatch.

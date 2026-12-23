# RE-010 #3920 HIP-3 disabled-state JSON enum dispatch

dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 924c530178a0769c5178afe25e611581b034819f plus accompanying
lib.rs and tests/enum_reader.rs. Change types: non-ui.

## Reproduce at this revision from root

    c=src/node115-hip3-disabled-state-codec
    d=research/work-items/RE-007-hip3-disabled-state-codec-115
    p=$d/json-enum-reader
    cargo test --locked --offline --manifest-path $c/Cargo.toml
    cargo clippy --locked --offline --manifest-path $c/Cargo.toml -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/enum_reader.rs $p/probe.rs
    python3 $p/replay.py | cmp - $p/offline.txt
    for k in json-unit-value json-key-cursor json-strict-unicode json-key-position json-key-escapes; do python3 $d/$k/replay.py; done

Python 3.12, Capstone 5.0.7, Rust 1.95.0. Only independent probes run.

## Evidence and implementation

Runtime logs: offline.txt includes complete ELF VA FDEs for callers
0x2bc44a0..0x2bc4766 and 0x44a0eb0..0x44a115c and their quoted
and unit helpers. At 0x2bc4517 and 0x44a0f2f the direct paths call
0x1e204c0 and 0x3fb9460. Both use slot 0x64e08f8 resolving to
0x5c56b60 and the same respective visitors as the earlier key packet.
Tables 0x60925c and 0x7cf704 select immediate output tags. Object tables
0x609270 and 0x7cf718 route the key result through the unit calls.
Success writes the tag at output +1 and zero at +0.

Reader +0x48 nonzero bypasses depth accounting. Otherwise decrement
+0x49 before consuming the brace. Reaching zero branches to code 24
without restoration. At 0x2bc4678 and 0x44a104c increment before
propagating the key or value error or checking the closing delimiter.
An absent close gives 3 and a different token gives 10 without consumption.

Proof of change: separate key and payload APIs previously required
external dispatch. DisabledState::read_json now parses either form and
preserves the suffix, including on the quoted path without colon scanning.
The static model reads delimiters, mask, error immediates, writer names,
signed tables and success tag assignments. It uses Python for complete
fixture strings and the sibling unit model for payloads. Probe 100+tag
denotes success, -2 groups identifier errors and -1 stops at type handoff.

## Results and limitations

Test results: 21 tests, Clippy, rustfmt and five earlier replays passed.
Two identical logs. 7424/7424 status, cursor and budget matches per
caller at each of opt 0 and 3. Includes every positive byte budget and
unchecked mode, both forms, escapes, extra entries and ASCII sweeps.
Removing restoration, closing with ] and reversing object tags broke
4067, 1550 and 1548 cases per copy. Shared catalogue-check on the
starting checkout reported stale research/catalogue/byte-coverage.json.
No native ABI, allocation, unwind, panic-path, general type diagnostic,
compiled equality or mask claim. Positive budget on checked entry and
valid UTF-8 document assumed. Existing windows, no registration or gate.
Next trace the non-null diagnostic calls 0x1d76fd0 and 0x3ef2ab0.

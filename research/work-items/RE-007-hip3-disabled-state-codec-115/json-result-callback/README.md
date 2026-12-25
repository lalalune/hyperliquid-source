# RE-010 #3920 HIP-3 disabled-state JSON Result callback

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5 with
the accompanying src/node115-hip3-disabled-state-codec changes. The catalogue
already has both JSON visitors. This tests a standalone implementation and
connects its Result layout to four caller sites. No additional window credit.

## Reproduce

Linux x86-64, Python 3.12, rustc/Cargo 1.95.0, GNU binutils 2.42.
From repository root with the existing lockfile run

```sh
p=src/node115-hip3-disabled-state-codec
q=research/work-items/RE-007-hip3-disabled-state-codec-115/json-result-callback
cargo test --offline --locked --manifest-path "$p/Cargo.toml"
cargo clippy --offline --locked --manifest-path "$p/Cargo.toml" -- -D warnings
rustfmt --edition 2021 --check "$p/src/lib.rs" "$p/tests/json_result.rs" "$q/probe.rs"
python3 "$q/replay.py" > work/json-result.log
diff -u "$q/offline.txt" work/json-result.log
```

## Evidence

Change types: non-ui

Test results: seven tests, Clippy and changed-file rustfmt passed. Replay
compiles the library and probe with edition 2021, PIE, opt-level 0 and 3.
Both agree with 1,761 vectors per target including four successes. The corpus
filters parent visitor_inputs to UTF-8 and appends four cases including a
location-like suffix and embedded NUL. Some inputs repeat.

Proof of change: compiling tests/json_result.rs against the base rlib via
rustc --edition 2021 --test with --extern node115_hip3_disabled_state_codec
failed with E0599 for visit_str. Previously from_name discarded the reason.
The new method returns a boxed diagnostic for a decoded identifier.

Runtime logs: offline.txt contains raw static bytes, object hash, relocation
bindings and offline Rust results. No captured code executed. Parent
instructions.tsv decodes the visitors. Replay reads .eh_frame and interprets
their instructions with the error call stubbed. The error message is inferred
from the nonempty helper path to 0x4365be and the four-choice formatter
through RELATIVE slot 0x64dfee0 to 0x5c4f1a0. It precedes position handling.
The native error object, formatter implementation and unwind remain open.

## Implementation and comparison

ELF VA ranges [0x2b954f0,0x2b955b7) and [0x4446dd0,0x4446e97)
match 180/199 and 182/199 bytes raw respectively. Both match 199/199
after placing PC32 operands at decimal offsets 20 (17-way length switch),
102 and 110 (SIMD constants), 157 (four relocated names) and PLT32 at
179 (0x2cf1360 or 0x45a8fe0). No masks. Helper placement assumes the
correspondence of the error call, without claiming helper identity.
Replay checks all switch destinations, both vectors and all name slices.
Flipping any operand or the branch byte at +0x26 leaves 198/199 matches.

At 0x1df030f and 0x3f7d95f the caller provides rsp+24, compares byte
zero with 1 and takes the success tag from rsp+25. At 0x1e20589 and
0x3fb9529 the same sequence uses rsp+16 and rsp+17. The visitor stores
the error pointer at output+8. Caller FDEs and slices appear in offline.txt.

## Results and limitations

Two relocation-qualified bodies, zero raw-identical bodies. No full gate,
integrated parser, allocator, dependency or whole-ELF claim. Next reconstruct
the object-key cursor and error branches in the first caller pair.

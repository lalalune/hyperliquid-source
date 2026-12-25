# RE-001 #3906 Foundation | Transition text into typed recurrence

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 562b288a0ca77f073e8d074a82a68a8bb713b49b. Previously the recurrence
API required constructed days and seconds. The independent Rust implementation
in src/node115-base/src/posix_recurrence.rs now parses a complete transition
field. Its tests are in the matching tests/posix_recurrence.rs. Cargo.lock unchanged.

## Reproduce

From the project root with work/ present, run

    python3 -B research/work-items/RE-002-node115-posix-recurrence/transition-text/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

Only source probes run. The script adds a visibility adapter to a temporary
copy of the vendored Chrono 0.4.38 tz_info module, retaining its parser.
It supplies the result enum needed for compilation and compares every day
variant and second value or rejection at rustc optimization levels 0 and 3.

## Evidence

Change types: non-ui
Test results: 5 tests passed. Each build agreed on 3891 accepted and 6327 rejected cases. make doctor and make verify passed. Baseline make catalogue-check failed at tools/byte_progress.py:390 with “Comparison evidence must be hash-pinned” for node115-small-body-421a740 in fp-node-runtime.json. No registry edits.
Proof of change: Both ELF VA calls 0x16236cd and 0x1623781 enter the same rule parser. The J branch excludes zero and the plain ordinal admits zero. Month/week/day use 1..12, 1..5 and 0..6. The slash path replaces 7200 with an ordinary unsigned or extended signed clock. Both call the colon scanner at 0x1623280. Hours stop at 24 or 167 inclusive, and the sign multiplies the entire seconds count. The caller owns delimiters, so the Rust interface requires exactly one field.
Runtime logs: offline.log contains readelf FDE extents, target hashes, raw difference offsets, existing relocation masks from dep-vendored-crates-01, Capstone bytes and 21 single-byte corruption checks. tests.log contains the focused Cargo results.

## Results and limitations

All three existing vendor windows agree outside their recorded relocation fields.
This adds semantic coverage and verifies internal call destinations. It adds no
new byte registration or gate. Exact production version, Rust ABI, error payloads,
indirect calls, unwind behavior and whole ELF identity remain open. Next recover
the surrounding pair of rules, abbreviations and POSIX offset sign convention.

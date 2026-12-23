# RE-001 #3906 Foundation | POSIX timezone text to UTC and civil offsets

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7ab9ac9a9c7bf8103331814e9b1a1d0f50ae06ed. Before this increment
src/node115-base/src/posix_recurrence.rs parsed one transition. PosixOffset
now accepts a complete rule and connects both transitions to the existing UTC
and civil selectors. No dependency or Cargo.lock change.

## Reproduce

From repository root with work/ present, run

    python3 -B research/work-items/RE-002-node115-posix-recurrence/zone-text/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

The sibling transition-text/check.py supplies the shared offline comparator.
The probe compiles the vendored Chrono 0.4.38 tz_info source in a temporary
directory with a visibility adapter. Only synthetic rule bytes and 2024
timestamps are passed to source builds. No host timezone lookup or node execution.

## Evidence

Change types: non-ui
Test results: Six focused tests passed. Both rustc builds matched 1304 accepted and 16716 rejected input/mode pairs. Every accepted pair was checked at 13 instants covering winter, summer and EST/EDT boundaries. The first packet also replayed unchanged. On this base make verify stopped at an unrelated packet digest mismatch for src/node115-frame-stream/src/lib.rs before catalogue-check could run.
Proof of change: At ELF VA 0x16266ad the POSIX consumer clears ECX before calling 0x16234e0. The other caller at 0x161ed9d sets CL from a version-tag equality with 2. The published Chrono comparison supports interpreting this as the extended TZif case. The parser invokes 0x1623100 for each name and 0x16233b0 for explicit offsets. Before negation the omitted daylight offset adds signed −3600 at 0x16235a2. After negation this increases seconds east by one hour. The type constructor at 0x1626220 admits lengths 3 through 7 and alphanumerics or signs. The raw parser admits hour 24 with minutes and seconds through 59, including a default daylight offset of 93599 seconds east for ABC-24:59:59DEF,J60,J300. The existing fixed-offset constructor retains its narrower range.
Runtime logs: tests.log and offline.log include the test results, tool versions, six readelf FDE ranges and hashes, 33 selected Capstone byte checks with single-byte negative controls, and all raw differences and relocation masks against the registered vendor rebuilds in dep-vendored-crates-01.

## Results and limitations

All six existing vendor comparisons have zero differences outside registered
fields. No new byte registrations or gate claims. Abbreviations are validated
and discarded. Error types, file selection, TZif decoding, indirect edges,
production compiler identity and the new Rust implementation's byte identity
remain open. Next trace the trailer extraction and rejection path feeding
0x161ed9d, including empty and colon-prefixed trailers.

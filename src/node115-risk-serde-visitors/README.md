# node115-risk-serde-visitors

Independently authored pure-`std` Rust (MIT, `#![forbid(unsafe_code)]`, zero external crates)
reconstructing 6 first-party node #115 `risk` `.eh_frame` FDEs (`4,699 B` total, `4,571 B`
raw-equal, `0` non-relocation differences):

- `0x3bde060..0x3bde2fa` (`666 B`): `OutcomeTracker` `FieldVisitor::visit_str` (RMP error niche)
- `0x3bde300..0x3bde59a` (`666 B`): `OutcomeTracker` `FieldVisitor::visit_str` (JSON error tag)
- `0x3bde5a0..0x3bdedda` (`2,106 B`): `SpotClearinghouse` `FieldVisitor::visit_bytes` (RMP error niche)
- `0x3bdede0..0x3bdf04a` (`618 B`): `SpotClearinghouse` `FieldVisitor::visit_str` (JSON error tag)
- `0x3bdf050..0x3bdf2ba` (`618 B`): `SpotClearinghouse` `FieldVisitor::visit_str` (RMP error niche)
- `0x5b09390..0x5b093a9` (`25 B`): `LogData` `Expected::expecting` (`"struct LogData"`)

See `research/work-items/RE-007-i3916-risk-serde-visitors-wave1/README.md`.

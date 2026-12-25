# node115-risk-funding-tracker-new

Independently written Rust (MIT) for node #115 `0x44d9510`, the FundingTracker constructor, which
matches in every byte outside relocation fields and one linker TLS relaxation (IE to LE). Field names
and order come from the serde names #115 keeps; types follow the RE-001 state harnesses. Evidence:
`research/work-items/RE-007-i3916-funding-tracker-new/README.md`.

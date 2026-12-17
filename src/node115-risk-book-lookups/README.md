# node115-risk-book-lookups

Independently written Rust (MIT) for node #115 `0x3c07530` (row lookup to an
f64 field, byte-matched modulo relocations) and `0x3c087b0` (id map, then row
side selection; partial, 341 B built against 338 B). `other_*`/`raw_*` only
keep the IndexMap helpers out of line. Evidence:
`research/work-items/RE-007-node115-risk-book-lookups/README.md`.

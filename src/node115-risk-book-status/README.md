# node115-risk-book-status

Independently written Rust (MIT) for node #115 `0x3c0f670`, a three-way
status of a slot key (held set, book ids, book rows) that byte-matches modulo
relocations. `other_*`/`raw_*` only keep the IndexMap helpers out of line.
Evidence: `research/work-items/RE-007-node115-risk-book-status/README.md`.

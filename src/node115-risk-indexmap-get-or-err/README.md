# node115-risk-indexmap-get-or-err

Independently written Rust (MIT) that rebuilds node #115 `0x3c068c0` and
`0x3c06b50`, two `IndexMap<u64, _>::get(&key).ok_or(code)` lookups next to
the spot clearinghouse code. `other_*`/`raw_*` only keep the IndexMap helpers
out of line as in the target. Evidence and limits:
`research/work-items/RE-007-node115-risk-indexmap-get-or-err/README.md`.

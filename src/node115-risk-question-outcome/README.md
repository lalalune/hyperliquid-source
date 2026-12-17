# node115-risk-question-outcome

Independently written Rust (MIT) for node #115 `0x3c0a5b0`, a question/outcome
compatibility check that byte-matches modulo relocations. `side_slots` models
the callee `0x46dfab0` (registered by the assets lane); `same_slot` is an
unmatched attempt at `0x3c049a0`; `other_*`/`raw_*` only keep the IndexMap
helpers out of line. Evidence:
`research/work-items/RE-007-node115-risk-question-outcome/README.md`.

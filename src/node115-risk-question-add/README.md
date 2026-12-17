# node115-risk-question-add

Independently written Rust (MIT) for node #115 `0x3c093d0`, which adds an
outcome id to a question and returns a clone of the question, and for the
derived question clone `0x3d37ae0`. It byte-matches
modulo relocations when built as a tikv-jemallocator 0.6.0 global-allocator
binary with ThinLTO and 16 codegen units (post-ThinLTO object from
`-C save-temps`). `copy_question` is a second caller that keeps
`Question::clone` out of line; `other_*`/`raw_*` only keep the IndexMap helpers
out of line. Field names are invented. Evidence:
`research/work-items/RE-007-node115-risk-question-add/README.md`.

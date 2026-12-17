# node115-risk-question-template

Independently written Rust (MIT) for node #115 `0x3c0c7c0`, which strips the
`template:` prefix from a question name and returns the rest as a new String,
else a static RiskError. It byte-matches modulo relocations when built as a
tikv-jemallocator 0.6.0 global-allocator binary with ThinLTO and 16 codegen
units (the post-ThinLTO object comes from -C save-temps). The many RiskError
variants only give the enum the target size (0x78 bytes) and keep its drop
glue out of line; their names are invented. Evidence:
research/work-items/RE-007-node115-risk-question-template/README.md.

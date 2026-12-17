# node115-risk-question-settle

Independently written Rust (MIT) for node #115 `0x3c08e50`, which settles a
question outcome to 0 or 1. It byte-matches modulo relocations when built as a
tikv-jemallocator 0.6.0 global-allocator binary with ThinLTO and 16 codegen
units (post-ThinLTO object from `-C save-temps`). Two source details are
needed: `Question` is not `Freeze` (a zero-sized `Cell<()>` marker is a stand-in;
the real reason the target re-reads the field is unknown), and the id iterator is built in a
plain (not `#[inline]`) helper `ids_of`. `other_*`/`raw_*` only keep the
IndexMap helpers out of line. Field names are invented. Evidence:
`research/work-items/RE-007-node115-risk-question-settle/README.md`.

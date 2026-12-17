# RE-009 #3923 · ABCI support search on both sides of a ring split

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ced92c0aa2dce5839e9fed1404abf9e51eec2fcf. Component abci.

## Evidence

Change types: non-ui
Test results: From the repository root run
`bash research/work-items/RE-017-node115-digest-vote-admission/flat-voter-search/check.sh`.
The existing Cargo.lock and rustc 1.95.0 sysroot suffice with Python Capstone
and GNU binutils. Only independent Rust executes.
Runtime logs: offline.log contains full static disassemblies with bytes,
tool versions, both locked offline profiles and Clippy with paths shortened.
Proof of change: previously replace_flat_hit required a known rank. New
support.rs locate20 and locate32 return the logical rank on a hit and the
insertion rank on a miss. tests/search.rs checks both across all 65 head
positions and nine lengths, including 0, 31, 32, 63, 64 and 65. Odd final
bytes identify rows, even bytes probe each gap. The payload varies inversely.

## Full FDE comparison

The parent admission records identify four direct lookup sites. The sibling
flat-support-replacement packet binds two write sites and row layouts.
verify.py checks all six call destinations and verifies .text VA minus
file offset is 4096. The search splits at the end of the allocation and
compares against the first wrapped key before choosing a slice. The return
registers carry the miss discriminant and logical rank. The independent
Rust adapter uses alloc VecDeque binary_search_by with keys at offset zero
and an aligned 72-byte value. It assumes valid sorted unique keys.

| ELF VA half-open | raw equal | after placement | proposal |
|---|---:|---:|---|
|0x24c98a0..0x24c9a9d|489/509|509/509|new foundation rust-alloc map search for 96-byte ABCI rows|
|0x24cbcb0..0x24cbe77|435/455|455/455|existing node115-foundation-map-search-24cbcb0, no additional credit|

Two separate opt-level 3 object builds agree. Five four-byte GOTPCREL
fields per function use the verified memcmp GLOB_DAT VA 0x64dfb50 plus
the object addend minus field VA. No masks or target text copied. Raw
hashes, offsets and complete placed comparison results appear in the log.
The opt-level 2 control gives only 493 bytes for the short key. Both
comparisons reject changes at either endpoint and each relocation.
This establishes emitted bodies at target placement only. Dynamic libc,
other callers, vacant insertion, representation changes and whole ELF
identity remain outside this result. No full gate requested. Next connect
the lookup result to the 64-entry promotion test and vacant insert.

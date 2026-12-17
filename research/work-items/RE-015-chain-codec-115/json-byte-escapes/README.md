# RE-015 #3909 • Scratch spelling for escaped chain keys

Global configuration (constants), Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 97fbfd4e7cb9df03b8cb3aeb04f90f84e487e93c.

## Reproduce

From the project root on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and Capstone 5.0.7 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-byte-escapes
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The log records the source and lock hashes, exact FDE ranges in ELF VAs,
raw bytes, relocation, table, test results and repeated optimized probe
hash. Flags are in check.sh. Only independent Rust runs on synthetic data.

## Evidence and comparison

Calls at 0x1deda20 and 0x3f7bef0 use slot 0x64e08f8. Its target
0x5c56b60 appends a run, consumes the backslash and calls 0x5c55f50
with esi=1. That FDE ends at 0x5c5610a. It advances the input field
at +16 before subtracting 34 and selecting a signed relative table
entry. replay.py derives the eight byte values from the actual stores
and checks their common length update at 0x5c56085. Unrecognized bytes
select code 12 and missing selectors select 4. Both paths call position
0x5c56920 through wrappers. The closing quote path at 0x5c56ca1
returns tag 1, scratch pointer and length. Both key readers check for
tag 2 and otherwise forward the spelling to their visitors.

Previously the plain API stopped at any escape. Independent MIT Rust
read_chain_key in src/node115-chain-name-codec now projects scratch
and borrowed strings through the same visitor while preserving the
plain API. The static oracle models scanning and error positioning
as in sibling json-plain-key and uses the existing 0x2690d70 visitor
interpreter. It compares diagnostic spelling, cursor, tag, code and
raw byte position. All 1,092 cases matched, including two offsets,
all 255 non-Unicode selectors, all 64 valid pairs at four run lengths
and trailing control or incomplete escapes. Six corrupted fields failed.

No complete function match, normalization, allocator, relocation or ABI
closure, registration or gate requested. Invalid UTF-8 spellings remain
outside scope. Next follow selector 117 through 0x5c56110.

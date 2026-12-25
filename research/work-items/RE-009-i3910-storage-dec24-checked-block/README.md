# RE-009 #3910: archived block check 0x41d5d90 (828 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. One complete `.eh_frame` FDE, `0x41d5d90..0x41d60cc`.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly; once_cell 1.21.4 comes from `src/node115-db/vendor`. No Cargo.lock, no registry crate.

## Question

[RE-009-node115-archive-admission](../RE-009-node115-archive-admission/README.md) established what this function
checks. Which source gives its exact body?

## Observations

- All 764 bytes outside 16 relocation fields are equal. Every call and GOT destination was read from #115, and
  the three loads of the empty trie root point to equal bytes.
- The function converts the wire block, compares its cached hash with a fresh header hash, then computes the ommers,
  transactions and optional withdrawals roots before it compares anything else.
- The order of the comparisons is state root, no ommers, ommers hash, transactions root, withdrawals root. For block
  number 0 the state and withdrawals roots must be the empty trie root; for any other the state root must be zero.
- Every failure writes the 16-bit code 0x165 and drops the block. Success copies its 0x378 bytes to the result.

## Inferences from the build controls

Each of these choices is needed by this model; other spellings may give the same code.

- The function returns early itself. With the checks in a helper that returns bool, the body is 857 B.
- References to the header and body are taken before the hash check (830 B otherwise).
- A small function returns the three roots together (855 B if they are bound one by one).
- The withdrawals comparison tests for an absent header root first. A plain `!=` differs in two bytes.

## Limits

`harness/types.rs` and `harness/block.rs` are stand-ins that fix offsets, sizes and unwind behaviour. The root and
hash functions there are not recovered code: only their addresses in #115 are checked. Of the error type only the
code, its offset and a 16-byte alignment are modelled. `other_roots` only keeps the root functions out of line.
All names are inferred. Bodies are unlinked: destinations are checked, not placed. Unwind tables are not compared.
`src/node115-db/archive-block/checked.rs` has the same checks and is not changed. No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-checked-block
    python3 -B $p/verify.py --self-test --rebuild        (about 20 seconds)
    python3 -m unittest tests/test_storage_i3910_dec24_checked_block_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output; the four
source controls must not match. `offline.log` is one run.

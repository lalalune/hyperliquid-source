# RE-005 · Validator signatures, bridge votes and nested L1 actions

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`. This packet
checks how signatures and nested data from 15 more L1 actions enter
both signing hashes. [arms.tsv](arms.tsv) binds the calls from
0x2bce570 to the actual FDEs and [prior dispatch observations](../RE-010-action-serialize-tag-dispatch-115/arms.tsv).

## Native fields

Offsets below are decimal bytes after the Action tag. [validators.py](validators.py)
specifies all input records, pointers, synthetic contents and integer
boundaries. These examples cover valid writer paths.

- 0x2d3fe50 reads the validator ID at 64 and a registration signature
  at 0. The child writer at 0x23bd710 encodes R_bytes and s_bytes as
  two arrays of 32 unsigned integers, including bytes above 127. The
  coldUser address starts at 176. Its separate signature at 96 goes
  through 0x2dd2be0 as two minimal hexadecimal scalars and a byte.
  The nonce occupies offset 168.
- 0x240c570 writes pairs of validator IDs and signatures followed by
  newActiveEpoch and nonce at 32 and 40. The contiguous path through
  0x226dd70 uses 104-byte entries, a start index at 16 and count at 24.
  Each ID at 0 precedes a signature at 32. The pair is always an array.
- 0x23cb720 at indices 30 and 46 reads a profile collection followed
  by epoch at 24. Index 30 appends a signature at 32. A single leaf
  in 0x238cb30 has 48-byte keys beginning at 0 and count at 0x21a.
  0x2699aa0 formats each u64 and two addresses into one hyphen-separated
  string. The API preserves address order without assigning roles.
- 0x27690d0 writes two lists. The leaf probes in 0x2387b20 and 0x23885b0
  use keys starting at 8, with lengths at 0xe6 and 0x36. The first list
  contains 20-byte addresses and the second contains u32 asset numbers.
  The Rust API takes entries in observed traversal order. It does not
  sort, deduplicate or build trees.
- 0x2919bf0 writes two addresses from 88 and 108, usd and nonce from 0 and 8
  and a signature at 16. The voteL1Hash and voteAbciDigest writers
  read a hash at 0, height at 32 and signature at 40.
- The vote at index 45 and the nested action at 83 share 0x291fe30.
  Their ETH record has the six event destinations in the relative table
  at 0x5fd578. The probe varies the discriminator at 64, all three
  unsigned identifiers and the 32-byte hash at 32.
- The outer tag and variant key at 28, 60, 79 and 88 remain a two-key
  map in compact mode. Only the child struct changes to an array.
  Unit children use nil. The four userOutcome arms at 0x5fd23c include
  a string niche and three high-bit discriminants. For CSigner voteJail
  the signer starts at 1 and the timestamp at 24. Inputs exercise
  February 29 and zero, three, six and nine fractional digits. The Rust
  reader borrows this text. Native date parsing is outside the codec.
- At 0x2917490 the token comes from 16. A zero selector writes a create
  map with nonce from 8. Values 1 and 2 emitted firstStorageSlot and
  customStorageSlot strings.

## Model limits and comparison

[unsupported.txt](unsupported.txt) retains the first failures. The
[signing instruction model](../RE-005-node115-action-signing/verify.py)
could not decode PINSRW at 0x1689495 on nonempty profiles and 0x1688a88
on fractional timestamps. The packet-local decimal_ops checks the
exact bytes of those two instructions and the two following MOVD stores.
It inserts one word into lane 1 and stores the low four bytes. All four
addresses must be visited. The model then resumes ordinary dispatch.
The Rust tests independently check the resulting profile values through
u64::MAX and the four exact timestamp forms.

[validators.tsv](validators.tsv) records 170 input cases and both
struct modes. Human-readable and binary flags gave identical results
on all 680 writer calls. The two digest columns are the 340 observations
at the modeled 0x1536a90 boundary from 0x36c2050 and 0x36c3180. Every
first Keccak input matched the named binary map with big-endian nonce
0x0123456789abcdef, absent vault and no expiry. The multisig route adds
the array header and addresses with bytes 21–40 and 41–60 in prefixed
lowercase hex. Both routes used chain selector 3 and a synthetic
recovered address. No captured program, keys or network were used.

The Rust work is in `src/action-wire/src/user.rs` and
`user/{nested,named,msgpack}.rs`. The tests in `tests/validator_wire.rs`
check field values, exact encodings, proper prefixes, malformed counts,
noncanonical child records and both signing paths. The [signed envelope
corpus](../RE-005-node115-signed-envelope/envelopes.tsv) independently
exercises all four wire modes for each tag. These are canonical output
checks. Native malformed-input acceptance, non-leaf collection paths,
execution eligibility and linked byte identity remain open.

## Reproduction

Use the repository root. The Python command checks the tables in memory.
Only `--write` replaces them. [validation.txt](validation.txt) contains
offline tool versions and results.

```sh
python3 -B research/work-items/RE-005-node115-validator-wire/validators.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```

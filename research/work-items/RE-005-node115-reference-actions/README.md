# RE-005 · Liquidation, validator profiles and reference prices

Target Linux x86-64 `artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. This action-wire
packet checks nested container differences in four signing bodies.
[arms.tsv](arms.tsv) binds each call from 0x2bce570 to its FDE using
the [serializer table](../RE-010-action-serialize-tag-dispatch-115/arms.tsv).
The offsets below are decimal bytes after the Action tag.

## Observations

At 0x25e5fe0 the two addresses start at 32 and 52. The request tag
is still a one-key map in compact mode. The comparison at 0x25e615c
selects Isolated when the first word equals 2^63 + 2. The u32 asset
is at 8. Cross uses the key liquidator_to_assets. The word 2^63 + 1
produces nil and the zero length case produces an empty sequence.
The ordinary split storage case passes through 0x21f3f50 to 0x2229530.
An early synthetic layout put the tree first and faulted in the model
at 0x101010101010139. The two address calculations at 0x22296fe and
0x222970a give the correct 48-byte stride and tree at 24. A liquidator
address at 0 precedes it. Each emitted pair remains an array in both
modes. The probes use single leaves with zero through eleven assets.

0x28bfa80 selects register for the ordinary string representation,
changeProfile at 2^63 and unregister at 2^63 + 1. The outer map keeps
its two keys. A register record holds a profile struct, unjailed and
initial_wei. The profile reads two strings at 0 and 24, u64 commission
at 48, four IPv4 bytes at 56, signer at 60 and flag at 80. The last two
fields read the flag at 96 and u64 at 88. The address example is
synthetic. No host lookup is performed.

The changeProfile record contains seven slots. The optional commission
starts at 8. Optional strings occupy 24 and 48. Optional IPv4 and
signer values start at 72 and 78. Unjailed at 77 is a bool.
Disable_delegations at 99 takes 0, 1 or 2 for false, true or nil.
The Ip map inside both profile forms remains a map even in array mode.

At 0x2769fd0 the two price lists use 0x2278390 and the scalar updates
occupy one nested struct. At 0x27680c0 the first list uses 0x2274a90,
the second uses 0x2278390 and the two scalar fields are top-level.
The former record places the lists at 0 and 32 and the optional strings
at 64 and 88. The latter uses 0 and 24, then 56 and 80. Each price pair
contains two strings in order. The first writer uses split storage.
The inputs start at the last slot of nonempty rings to exercise wrapping.
The second writer uses a contiguous first list. The optional scalars
always retain their positions, including nil and empty strings.

## Results and scope

[records.py](records.py) builds 73 synthetic records and checks 292
writer calls. [records.tsv](records.tsv) preserves both wire modes and
146 digests from 0x36c2050 and 0x36c3180 at the 0x1536a90 boundary.
The first Keccak input must contain the named binary map and nonce
0x0123456789abcdef followed by the absent vault byte. There is no
expiry. The payload case prepends the three-element array header and
the two prefixed hex addresses containing bytes 21–40 and 41–60. The
[static instruction model](../RE-005-node115-action-signing/verify.py)
uses chain selector 3 and a synthetic recovery result. It never starts
the captured executable. No signing keys or network were used.

`src/action-wire/src/user/nested.rs` and `user/nested/reference.rs`
implement the observed schemas. `tests/validator_wire.rs` checks field
values, order after wrapping, integer widths, nullable fields, exact
encodings, proper prefixes, damaged keys, IPs and tuple headers, and
the two digests. `tests/signed_envelopes.rs` and `tests/multisig_wire.rs`
check these four additional conversions on the prior outer corpora.
The Rust API takes sequences in traversal order. Native parser errors,
tree traversal beyond the leaf cases, eligibility, writer failure
behavior and full component identity remain open.

Use the repository root. The Python command compares regenerated tables
in memory. Pass `--write` only for replacement. [validation.txt](validation.txt)
contains the offline results and tool versions.

```sh
python3 -B research/work-items/RE-005-node115-reference-actions/records.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```

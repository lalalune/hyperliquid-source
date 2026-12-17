# RE-015 #3909 • Quoted JSON chain values

Global configuration (constants), Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
based on 2e7090ba8475049afbe701ede82c34b7a27a9418.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 on Linux x86-64 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-quoted-value
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The script specifies offline Cargo and rustc options. offline.log
retains the source and lock hashes, repeat build hash, test results,
FDE bytes, linked ELF VAs, dispatch data and vector hash. Local checkout
prefix removed. Only the new Rust and offline analysis tools execute.

## Evidence

Both outer FDEs [0x2674e40,0x26750ec) and [0x467f590,0x467f83c)
skip whitespace with 0x100002600 and peek for quote or left brace.
They select 5 at end and 10 for other tokens through 0x1d75420 and
0x3ef1a90. The quote calls at 0x2674ebf and 0x467f60f leave the
opening delimiter for [0x1e220f0,0x1e22213) and [0x3fbaf10,0x3fbb033).
Both call through 0x64e08f8 (RELATIVE to 0x5c56b60), then visit at
0x2690d70 or 0x46826b0. The five signed offsets relative to each of
0x5f2970 and 0x7d3f9c select writes of 0..3 at output+1 or the
error-pointer copy to +8. No trailing separator check on this leg.

## Implementation and comparison

Previously the key reader required a colon. Independent MIT Rust
read_chain_value in src/node115-chain-name-codec shares decoding
and cursor handling while returning immediately after a quoted value.
The static model reads the masks, codes and table destinations and
interprets both visitors. String decoding and position helpers use
the contracts in the sibling JSON escape and position packets.
Across two offsets and two whitespace prefixes, 30,712/30,712
cursor, tag, code and location tuples matched including every suffix
byte on known and unknown names. Five flipped fields were rejected.
13 Rust tests passed. No allocator, unwind, ABI or compiled byte
comparison, masks, window registration or gate change. Neither outer
entry proves an upstream UTF-8 invariant. Invalid spellings remain
outside the model. Next follow the left brace into the key readers
and unit payload checks.

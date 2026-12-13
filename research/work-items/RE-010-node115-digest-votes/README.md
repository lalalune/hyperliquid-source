# RE-010 · How do VoteL1Hash and VoteAbciDigest authenticate a vote?

**Correction for #115.** The signed tuple uses BLAKE3. The original
SHA-256 fixtures in this packet are retained as negative controls.
The two algorithms share the eight initialization words at 0x457ae0.
The update and finalize slots at 0x64df510 and 0x64df518 resolve to
0x160b3a0 and 0x160bcd0. The first handles 1,024-byte chunks and the
second sets the root flag at 0x160bd08. The [linked vote hash
study](../RE-012-node115-gossip-vote-hash/vote.py) checks the common
context layout against the ABCI hash path. The current dispatch tests
use its BLAKE3 fixtures. The logs below describe the earlier build.

The sole input is Linux x86-64 node #115 at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`, component
`action-dispatch`. All target addresses are linked virtual addresses.
The ELF was read as data. No target execution, private key, chain action or
public network was used.

## Observed code

[The earlier tracker handoff](../RE-010-node115-digest-vote-handler-tracker/README.md)
joins direct and nested arms. This packet follows the signing preimage and
reconstructs both inner functions, including their error and success returns.

| Index | Wrapper | Inner FDE | Hash | State offset | Tracker |
| --- | --- | --- | --- | --- | --- |
| 86 | 0x2c16eb0 | 0x283ad10..0x283af1e | 0x38d2920 | +0x3d98 | 0x27606d0 |
| 87 | 0x2c19610 | 0x294fdd0..0x294ffde | 0x38d2b00 | +0x3e50 | 0x2760bc0 |

The payload begins eight bytes past the action tag. Both inner functions
assemble height at payload +0x20 followed by all 32 digest bytes from +0.
Both hash callees reach 0x41d4610 and use the shared initialization words at
0x457ae0. The serializer emits a two-item MessagePack array. The first
item uses the shortest unsigned encoding. The second is a 66-byte string
with a literal `0x` and two lowercase hex digits for each digest byte.
The routines at 0x3d517e0 and 0x41c6110 supply integer and string prefixes.
The formatter at 0x2eabb50 reads the digit table at 0x455d40.
`records.json` contains hashes and selected instruction records for 19
complete FDEs, including ten resolved ELF slots. Full extents are verified
before selecting the witnesses.

The recovery call takes the signature at payload +0x28 and the computed
hash. Its slot 0x64e0ad8 resolves to 0x1536a90. Failure gives 0x7e.
A difference from the original caller in any of the 20 address bytes gives
0x12e. The unsigned height comparison follows both checks. Values at or above
0x0ccccccccccccccc return 0x154 with the height. On success the tracker
receives a signature pointer, height, digest and signer. Tracker result
word 0x1a2 selects reply tag 10 with a boolean. Other results propagate.

## Implementation and controls

`src/action-dispatch/src/digest_vote.rs` uses the shared BLAKE3 vote hash
and the public signature recovery primitives. The comparison harness
below treats the hashing calls as opaque boundaries.
`selection.rs` calls it after shared admission and hands the verified record
to the appropriate continuation. The tracker consumes additional state
including a separate history at +0x3f08. The callback owns downstream state
changes. This packet makes no claim about tracker eligibility, quorum,
history authority, or a real digest's provenance.

`vectors.py` reproduces the superseded SHA-256 addresses. With compact
scalars r = s = 1 and even y for R at x = 1, the recovered public point
is R minus the message scalar times G. Python hashlib and Nettle's Keccak
permutation produce the public message and address fixtures. No signing is
needed. The 13 heights in `vectors.tsv` include all unsigned encoding
boundaries, the admission threshold and u64::MAX. The updated Rust test in
`tests/handler_admission.rs` exercises both arms with BLAKE3, including a distinct
effective alias, bad signatures, changed digest and failure ordering.

`vote.rs` and `recovery.rs` form a standalone code generation experiment.
The hash, recovery and tracker bodies are opaque call boundaries. They
are never executed. The layout of padding, the optional borrowed signature
in the constructor and the unused enum variants are compiler projections.
They do not identify the original Rust types. An earlier constructor with
a direct signature reference leaves 31 non-relocation differences per
function. `before.patch`, `negative.hex` and `negative.json` preserve it.
The final constructor fills the digest, signature and signer in stages.

| Function | Raw equal | Equal after excluding three rel32 fields |
| --- | --- | --- |
| VoteL1Hash | 514/526 | 514/514 |
| VoteAbciDigest | 515/526 | 514/514 |

`comparison.json` and `rebuilt.hex` record two reproducible complete
function windows outside the 105-FDE dispatch closure. Only the ELF
relocation fields at offsets 82, 99 and 388 are masked, each four bytes,
PLT32, GOTPCREL and PLT32 respectively. Each symbol, addend, destination
and slot binding is checked separately. Eight controls change each entry
opcode or one of the six relative fields. There is no raw identity or
whole-module equivalence claim. The callee implementations, all data
dependencies and the eventual linked layout remain separate obligations.

## Reproduction

From the root with Python 3.14.10, Capstone 5.0.7, libnettle.so on little-endian
x86-64, patch, rustc 1.95.0 and locked offline Cargo dependencies, run the
following. The verifier compiles both fresh builds with optimization, overflow
checks, thin LTO and 16 codegen units. It calls the existing admission
packet's ELF helpers and compares every exported record.

```sh
e=research/work-items/RE-010-node115-digest-votes
export PYTHONDONTWRITEBYTECODE=1
python3 "$e/verify.py"
python3 "$e/vectors.py"
python3 "$e/compare.py"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

`offline.log` records the static checks. The first debug run in
`vote-tests.log` failed an EVM guard test while that handler was changing.
The later debug and release logs both contain 41 passing dispatch tests.
The exchange and rebuilt node tests run local source code, including
loopback networking in the node suite. Checkout prefixes are removed.

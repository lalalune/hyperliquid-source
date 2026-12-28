# RE-010 #3912 · Signed bundle and action refusal order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e25807286bc, synchronized through 06c1fb2ac94.

## Which error survives nested decoding?

The [mapped inventory](../RE-010-node115-action-wire-mapped-inventory/)
and node runtime both claim the 1,764-byte bundle entry at 0x36abb10.
The [ownership study](../RE-001-node115-function-owners/slice1-lower-double-claims.tsv)
lists runtime as a lead. This work follows the wire behavior at their
shared boundary. It leaves ownership and the unmatched body open.

[verify.py](verify.py) interprets the bundle, the actual header decoder
at 0x32679a0, the bounded record reader at 0x38d8420 and the body
selector at 0x38d96c0. For successful rows it calls the named writer
at 0x2bce570 with the Action at row +16. It uses synthetic input,
modeled hash and recovery results, allocator and memory hooks from
the [body probes](../RE-010-i3912-written-action-bodies/). The hash
hook checks the signed prefix length. No captured execution, private
keys or cryptographic equivalence claims.

| First failing check | Tag |
| --- | --- |
| Bundle below 135 bytes | 0x8a |
| Broadcaster recovery | 0x7e |
| Declared header beyond the signed prefix minus nonce and length word | 0x8b |
| Invalid MessagePack length vector | 0xc0 |
| Sum overflow or above 50,000,000 | 0x8b |
| Sum differs from the payload size | 0x8c |
| Record below 76 bytes | 0x8a |
| Missing bytes for selected fields or empty body | 0x8b |
| Bad vault, frontend or expiration flag | 0x8d, 0x8e or 0x8f |
| Unknown action selector | 0xb2 |
| Inner reader failure | Propagated, including 0x83 and 0xc0 |

The [113 vectors](cases.tsv) retain the offending byte at result +2 for
invalid flags and unknown selectors. Phase counts the reached stages
from recovery through header, record and body. The maximum sum test
uses a small mismatched payload so the exact cap gives 0x8c and one
more gives 0x8b. No oversized allocation is needed. Every cut from
56 through 116 bytes of a complete record is checked. A bad later
record drops all earlier results. Header padding and trailing bytes
after a complete MessagePack action both survive in the tested cases.

## Reconstruction

[SignedActionBundle::try_decode](../../../src/node-runtime/src/peer_sync/mempool.rs)
returns the first error and retains the body decoder's error type.
Existing consumers continue to receive an optional bundle through
decode. The [integration test](../../../src/hl-node/src/client_block_sync/bundle_errors.rs)
checks the tag, detail byte, whether recovery ran, both entry points'
acceptance, signature byte order, nonces, vault, frontend, expiration
and named action bytes. One bundle combines an omitted EVM choice,
a deposit, dusting and vote ee. The test supplies the same recovery
outcomes through a mock curve. It compares no recovered address.
The full native error payload, cleanup and whole-function match remain open.

## Replay

~~~sh
p=research/work-items/RE-010-i3912-bundle-errors-115
python3 -B "$p/verify.py" | diff - "$p/target.log"
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/node-runtime/Cargo.toml --offline --locked -j3 \
  --test gossip_replay --test nv_bootstrap -- bundles:: mempool::
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j4 \
  --lib -- client_block_sync transfer_switch_vote global_votes l1_to_evm::tests
~~~

[Runtime](runtime.log) and [node](offline.log) logs start at test
execution. Local build used test debug info disabled, OpenSSL 3
and CXXFLAGS=-include cstdint.

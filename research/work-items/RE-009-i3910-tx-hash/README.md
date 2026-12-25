# RE-009 #3910 · Empty transaction hash cells in the archive writer

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of the archive writer's `Et` key. All addresses are ELF VAs.

## Result for the writer

Use `tx.tx_hash().as_slice()` on the existing
[`checked::SignedTransaction`](../../../src/node115-db/archive-block/checked.rs)
for the 32 bytes following `Et`. Iterate in body order. The 0x5b57860
forwarder takes the pointer and count at +0x338 and +0x340, advances by
336 bytes and increments the zero-based index once per transaction.
At 0x5b57943 it calls 0x5adfc70, copies two 16-byte halves from the
returned pointer and passes the resulting key and the height/index
payload to 0x57c5120 at 0x5b57973.

The [archive submission study](../RE-009-i3910-pair23-B-archive-submit/)
used prefilled hash cells. The [builder study](../RE-011-i3918-builder-log-scan/)
identified 0x5602e7d and 0x5606ed5 as other callers. This packet follows
the five nonzero-state branches of 0x5adfc70 into their actual hash
implementations. It checks both builders' call and copy instructions as
well as the archive use.

## Signed input and cache

[probe.rs](probe.rs) uses the archive-block alias of
`EthereumTxEnvelope<TxEip4844>`. Rustc emits both public hash pointers
as references to one 235-byte function. The original source spelling
could have been either `hash()` or `tx_hash()`. [model.py](model.py)
starts with those two function pointers, checks the five PC32 table
labels, follows their calls to five initializers and resolves the two
ABS64 entries of each vtable. The fresh constructors independently give
the enum tag, signed data at +16, signature layout, and initial state 3
in compiler IR. The two object builds agree byte for byte.

[verify.py](verify.py) checks the full accessor FDE at
0x5adfc70..0x5adfd5b, the jump table at 0x93c73c and each row below.
Cache offsets are from the envelope. Signature offsets are from the
signed data. The final column is the method selected by Once on a miss.

| Tag | Cache | Signature | Initializer | Vtable | Callback at +32 |
| --- | --- | --- | --- | --- | --- |
| Legacy 0 | +0xe8 | +0x90 | 0x5b0861f | 0x64bc918 | 0x5b07e60 |
| 2930 1 | +0xf8 | +0xa0 | 0x5b0858d | 0x64bca08 | 0x5b08210 |
| 1559 2 | +0x108 | +0xb0 | 0x5b085d6 | 0x64bc990 | 0x5b080d0 |
| 4844 3 | +0x128 | +0xd0 | 0x5b084b6 | 0x64bc9e0 | 0x5b08420 |
| 7702 4 | +0x118 | +0xc0 | 0x5b08668 | 0x64bc8d8 | 0x5b081c0 |

A zero word at cache+32 returns the stored bytes. On a miss the initializer
rechecks that word and passes the state address, force flag 1, capture
pointer and vtable to the Rust Once runtime through 0x64df9f0. The five
separate constructor paths in 0x176d6c0 also write state 3 at the inferred
offsets before testing them. These independent construction sites establish
the empty state. They are separate from the writer's own callers.

For a fresh uncontended cell, 0x5c87d93 changes 3 to 1 using compare and
exchange. The indirect call at 0x5c87e44 uses vtable+32. It passes the
captured signed transaction and the signature directly after its transaction
fields to the hash function. Both vtable methods have the same argument
layout and hash destination. The method writes 32 result bytes to the
cell. The exchange at 0x5c87e4a publishes 0 on normal return, and the
accessor returns the original cell pointer. State 1 can wait, state 2
can retry in the forced path and bit 2 denotes waiters. The verifier
checks the successful path and the location of the poison store. It does
not simulate concurrent scheduling or panic propagation.

## Input to Keccak-256

The bytes are the signed EIP-2718 representation. Legacy starts directly
with the RLP list. Types 1 through 4 start with exactly one type byte
followed by the signed RLP list. There is no outer RLP string wrapper,
archive height, transaction index or MessagePack prefix in this hash.
The final three fields are v, r, s for legacy and parity, r, s for typed
transactions. A typed parity bit becomes RLP 0x80 or 0x01. The signature
values come from the transaction, including when a cache is empty.

| Tag | Hash body | Field encoding | RLP fields before the signature |
| --- | --- | --- | --- |
| 0 | 0x14326a0 | 0x14323d0 → 0x1432060 | nonce, gas price, gas limit, to, value, input |
| 1 | 0x4e2c7a0 | 0x142faa0 | chain ID, nonce, gas price, gas limit, to, value, input, access list |
| 2 | 0x59fb820 | 0x142d420 | chain ID, nonce, priority fee cap, fee cap, gas limit, to, value, input, access list |
| 3 | 0x59fad40 | 0x142aee0 | type 2 fields, blob gas fee cap, blob versioned hashes |
| 4 | 0x59fb2b0 | 0x1428460 | type 2 fields, authorization list |

Legacy uses 27 + parity without a chain ID and 35 + 2 × chain ID + parity
otherwise. The legacy encoder checks at 0x14325bc and adds 35 at 0x14325d7
or 27 at 0x1432657. The type 3 hash operates on the plain blob transaction
without a sidecar. All methods use the two integer encodes for r and s,
then Keccak absorb at 0x633a380 with rate 136, padding 0x01 and a terminal
0x80 bit, and a 32-byte squeeze at 0x633a460.

[source.py](source.py) checks the field order and call chain in the local
Alloy 2.1.1 sources. [anchors.json](anchors.json) identifies the compiler
evidence by path and digest. The prior [typed](../RE-002-node115-tokio-alloy-trie-typed/),
[imported](../RE-002-node115-tokio-alloy-trie-imports/),
[legacy](../RE-002-node115-tokio-alloy-trie-decoders/) and
[encoder](../RE-002-node115-tokio-alloy-trie-encoders/) builds supply the
five complete hash bodies and the field encoders. The verifier checks
the linked bytes, typed immediates, signature loads and final hash calls.

## Checks and limits

* [object.json](object.json) preserves compiler input bytes and field
  positions. The accessor, five initializers and ten callbacks match
  1,214/1,376 raw bytes and 1,172/1,172 bytes outside 51 four-byte
  compiler references. The comparison checks the observed destinations.
  The alternate [accessor](../RE-011-evm-envelope-hash-22da790/) also
  matches the compiler input outside its fields.
* [records.json](records.json) preserves the instruction evidence,
  inferred input order, FDE extents and checks for 21 earlier compiler
  bodies covering 21,229 bytes. All five hash bodies match fully. The
  legacy capacity calculation at 0x1432a30 still has three masked
  references at +12, +384 and +397. The verifier checks their observed
  referents as the legacy length method and two overflow locations.
* The retaining probe emits shorter 672-byte typed hash implementations.
  Their helper symbols confirm the type mapping. Body identity for the
  typed hash routines relies on the earlier compiler evidence, including
  the documented alloy-eip2930 0.2.3 panic-location choice. The pair
  harness itself locks alloy-eip2930 0.2.4 and bytes 1.11.1.
* [offline.log](offline.log) records 57 rejected corruptions, including
  type bytes, tag dispatch, signature offsets, changed cache state
  branches, callback swaps, field calls, digest length and writer stride.
  There is no claim of independent global placement, a single linked
  build, verified signatures, running the target, or a new registry gate.

## Reproduce

From the repository root with Python 3.12, pyelftools 0.33 and Capstone
5.0.7, the offline comparison requires the pinned node image and existing
evidence. Only static reads and local mutation controls run.

```sh
set -eu
p=research/work-items/RE-009-i3910-tx-hash
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/tx-hash-check.log
cmp "$p/offline.log" work/tx-hash-check.log
```

For the compiler probe use Linux x86-64, Rust 1.95.0, LLVM 22.1.2 and
the cached locked archive-pair-drop dependencies. [build.log](build.log)
contains selected Cargo output, compiler version, both object hashes
and both comparison outputs. The first compilation prepares dependencies
for reuse. The probe emits object code and IR only.

```sh
p=research/work-items/RE-009-i3910-tx-hash
bash "$p/build.sh" work/tx-hash-a
PAIR_DEPS="$PWD/work/tx-hash-a/target/release/deps" bash "$p/build.sh" work/tx-hash-b
cmp work/tx-hash-a/tx_probe.o work/tx-hash-b/tx_probe.o
python3 -B "$p/model.py" work/tx-hash-a
python3 -B "$p/model.py" work/tx-hash-b
```

Initial evidence capture added `--record` to model.py and verify.py.
Neither the captured node nor a transaction or network service was run.

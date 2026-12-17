# RE-011 · #3918 · Signed transaction to Reth115 wire

Slice A, bx_kg44v4m7_agent-1. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2f54edca0. This packet and the EVM shard add the previously unregistered
ELF VA interval [0x176a1f0, 0x176b3f1). No gate changes.

## Observation

The [list converter](../RE-011-node115-evm-signed-list-1768fe0/README.md)
calls through 0x64e22c0 at 0x1769086. The RELATIVE addend points to this
complete 4,609-byte FDE. The dispatch reads a five-entry table at 0x4813ac.
Each arm copies a signed payload to the stack and checks a state word
before transferring fields. Both entries of each initializer's callback
vtable form the signature pointer using the displacement below.

| Tag | Inferred payload | Entry | Copy bytes | Initializer | Signature offset |
| --- | --- | --- | ---: | --- | ---: |
| 0 | Legacy | 0x176a21b | 256 | 0x176d128 | 144 |
| 1 | EIP-2930 | 0x176ab84 | 272 | 0x176d203 | 160 |
| 2 | EIP-1559 | 0x176a6ff | 288 | 0x176d171 | 176 |
| 3 | EIP-4844 | 0x176a915 | 320 | 0x176d1ba | 208 |
| 4 | EIP-7702 | 0x176a38f | 304 | 0x176d0df | 192 |

## Interpretation

The wire conversion forces the hash even though it emits only the transaction
and signature. A warm OnceLock skips initialization. For EIP-7702 the cold
path rejoins before authorization conversion at 0x176a5b7. Its callee
0x1769260 also serves [unsigned transactions](../RE-011-node115-evm-tx-wire-176b400/README.md).
The unwind path at 0x176b3bb drops the access list and at 0x176b3e0
dispatches the saved input buffer destructor through vtable offset 32.

The MIT layout model adapts the unsigned packet and the signed list's
envelope. Ordinary inline hints with 16 ThinLTO codegen units reproduce
the stack layout. Forcing the EIP-7702 conversion inline gives 4,608 bytes
and a different stack frame. Truncating the nonce yields 4,653 bytes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, GNU binutils 2.42 and pyelftools.
Run from the root with the locked toolchain. Three Rust tests cover strides,
cache hits and misses, retained fields, parity 255 and cleanup on parity 256.

```sh
p=research/work-items/RE-011-node115-evm-signed-wire-176a1f0
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/kg44/test
python3 "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Proof of change: [Comparison records](records.json) retain the complete
object relocation list and all unequal offsets. Two isolated builds agree.
4,519 bytes are raw equal. All 4,497 bytes outside 28 four-byte PC32, PLT32
and GOTPCREL fields agree. The 19 exact symbols bind to 19 destinations.
The verifier checks both vtable slots on each side, all five jump addends
relative to the table base, the invalid Once message and its nested source
Location including the file path. Seven corruption controls include a
swapped hash association that preserves a bijection.

Runtime logs: [Offline tests and comparison](offline.log). signed.bin is
the unmodified STT_FUNC section. The node was read statically.

## Limits

The five unresolved Rust hash providers mark the boundary of this object
comparison. Tests count calls using a test-only provider. Hash algorithms,
callee bodies, dynamic buffer vtables, unwind metadata, original type names
and full transaction replay remain open. The reverse conversion at
0x176d6c0 is a separate question.

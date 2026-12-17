# RE-011 · #3918 · EIP-7702 signed authorization serializers

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet and fp-evm.json add two previously uncovered MessagePack
element writers. The MIT Rust source adapts the [Write](../RE-011-i3918-evm-tx-write-2331bf0/)
and [Vec](../RE-011-i3918-evm-vec-dynamic-23326f0/) harnesses at
d2067cfb87. Their verifier modules supply the ELF readers, build driver
and relocation checks.

## Observations

| Output | Complete .eh_frame FDE, half-open ELF VAs | Raw equal | Relocations |
|---|---|---:|---:|
| Write | 0x2337060..0x23372b4 | 534/596 | 19 |
| Vec | 0x23372c0..0x2337665 | 870/933 | 18 |

The EIP-7702 calls at 0x2333e7b and 0x2333aad enter the authorizationList
adapters at 0x233bc40 and 0x2339e80. Their compact branches reach
0x2258060 and 0x2262880. The former calls Write at three sites and
Vec at 0x225828b. That call passes a stack address in RDX, in contrast
to the writer pointer loaded at 0x2258250. All four element calls in
0x2262880 reach Vec. The comparison checks these eight direct edges.

Both writers have six fields. Named Write passes all keys to 0x25e8750.
Vec stores chainId, address and nonce inline and passes yParity and r
to 0x25e8bf0. Both pass s to a keyed helper. The observed offsets are
chainId +0, r +32, s +64, nonce +96, address +104 and yParity +124.
Both copy nonce to a stack slot. The loads at 0x23371a6 and 0x2337441
zero-extend the entire parity byte before the key call.

## Interpretation and limits

The 128-byte model follows those offsets and the list writers' shift
by seven. The trace records external calls and injected failures.
Only the Vec header and first three keys are emitted inline. The source
keeps a second Vec element layout to retain the reserve ABI. Separate
key and value error propagation gave 550 and 903 bytes. Returning the
nested result from each field helper reproduced both error paths.
The 255 test checks forwarding only. Valid signature constraints, full
word representations, leaf codecs, allocation and unwind metadata remain
open. Next compare the surrounding list writers. No gate change.

## Evidence

Change types: non-ui

Proof of change: Two relocation-qualified matches and zero raw-equal
bodies. 1,404/1,529 bytes agree raw and 1,381/1,381 agree outside 37
four-byte PC32 or PLT32 operands. One bijection across the object covers
15 code destinations and six complete key objects. There are no jump
tables. [records.json](records.json) retains bindings, literal bytes,
raw differences and hashes. bodies.bin concatenates unmodified STT_FUNC
sections.

Test results: Three tests cover layout, named and compact modes, parity
0, 1 and 255, maximum nonce, every trace failure and 25 Vec capacities.
Recompiled controls change the field count, referenced and inline keys,
s source and parity width. Each fails the comparison.

Runtime logs: [offline.log](offline.log) records the offline checks.
The verifier compiles tx.rs with rustc +1.95.0 --edition=2021
--crate-type=bin --emit=obj -O -Ccodegen-units=1. No captured code runs.
From this directory with pyelftools 0.33 run

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```

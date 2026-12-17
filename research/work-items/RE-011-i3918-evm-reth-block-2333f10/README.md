# RE-011 · #3918 · Reth115 sealed block MessagePack Write serializer

EVM Slice B, bx_kg44v4m7_agent-2, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet and fp-evm.json add the previously uncovered block writer
called by the Reth115 variant. The MIT source adapts the [Write
envelope](../RE-011-i3918-evm-envelope-2336a80/) at 8c01474f04.
The verifier imports the [field writer](../RE-011-i3918-evm-tx-fields-2339dc0/)
object reader and the tx-write packet's compiler and comparator.

## Observations

In the enclosing FDE at ELF VA 0x22eb000, calls at 0x22eb03e and
0x22eb060 write a single-entry map and its seven-byte key Reth115
(0x5eab42). The direct call at 0x22eb074 reaches the complete
[0x2333f10, 0x2334200) FDE. The comparison covers only this callee.

The outer pair contains header and body. The inner header pair writes
hash from +0x300 via 0x298c640, then header from +0 via 0x22daf00.
Both pairs choose between map and array via the byte at writer +11.
The call at 0x23340af passes BlockBodyWire and count three. The
remaining writes use the returned writer.

| Body key | Block offset | Call | Destination |
|---|---:|---|---|
| transactions | 0x320 | 0x23340f9 | 0x2209d10 |
| ommers | 0x338 | 0x233413e | 0x225fa60 |
| withdrawals | 0x350 | 0x2334184 or 0x23341da | 0x226a420 or 0x2270560 |

At 0x2334179 the first withdrawals word is compared with 1 shifted
left by 63. Equality takes the no-value call. The other path passes
the key Withdrawals and a reference to the field.

## Interpretation and limits

Option<Vec<u64>> models the observed niche and pointer layout. The
element type, actual list encodings and full header representation
remain open. The trace models external events and failure propagation.
Inlining the key and list calls directly gave 748 bytes. Returning
the list writer's result through a field helper and keeping withdrawals
as a separate field reproduced all 752 bytes. The harness does not
claim the enclosing conversion, callees, unwind or link equivalence.
Next compare the body list writers. No gate change.

## Evidence

Change types: non-ui

Proof of change: One relocation-qualified body. 656/752 raw bytes and
644/644 non-relocation bytes agree. The verifier checks 27 four-byte
PC32 or PLT32 fields, a bijection over ten code destinations and eight
literals, and the complete named objects for the pooled hash and body
keys. No jump table occurs. [records.json](records.json) retains the
original raw differences, bindings, key bytes and hashes. bodies.bin
contains the unchanged compiler section.

Test results: Two tests cover layout, both modes, absent, present empty
and nonempty withdrawals, and errors at each trace event. Recompiled
variants alter the count, pooled hash key, Withdrawals name and
transactions callee.

Runtime logs: [offline.log](offline.log) records the offline tests and
controls. The verifier uses rustc +1.95.0 --edition=2021 --crate-type=bin
--emit=obj -O -Ccodegen-units=1 tx.rs. No captured code runs.
From this directory with pyelftools 0.33 run

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```

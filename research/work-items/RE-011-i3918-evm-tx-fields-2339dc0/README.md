# RE-011 · #3918 · Transaction field writers

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and source for parent records and compiler invocation
`260954de7918b41f945353ec60efb8eaa562d3a9`.
Can we distinguish the out-of-line MessagePack writers called by the
[five body dispatchers](../RE-011-i3918-evm-tx-write-2331bf0/) using their
whole FDEs, including the two otherwise identical encoders for the key `to`?

## Observations

The parent dispatchers have 15 direct calls to these seven previously
unregistered FDEs. VAs are ELF coordinates. records.json lists every parent
call, checks the exact STT_FUNC extent against .eh_frame and retains every
raw difference and relocation. The writer tests byte +11 for zero. When
nonzero it calls 0x25e8750 to emit the key and returns on failure. The
value paths end in tail transfers.

| Start | End | Key | Value destination | Raw equal |
|---|---|---|---|---:|
| 0x2339dc0 | 0x2339e1c | to | 0x298ac30 | 82/92 |
| 0x233a080 | 0x233a0e0 | blobVersionedHashes | 0x21fde40 | 81/96 |
| 0x233a0e0 | 0x233a14b | accessList | 0x226c670 | 92/107 |
| 0x233af30 | 0x233af8c | to | 0x26e5610 | 82/92 |
| 0x233b370 | 0x233b3c6 | supplied by caller | 0x29fe6a0 | 80/86 |
| 0x233b8a0 | 0x233b8fc | maxFeePerBlobGas | 0x2968180 | 82/92 |
| 0x233bc40 | 0x233bca0 | authorizationList | 0x2258060 | 81/96 |

The EIP-1559 `to` helper reaches the same destination as the inline
Legacy and EIP-2930 field paths. The blob and delegation variants share
the other `to` helper. The access-list path also loads `AccessList` at
0x5ea935 after the conditional `accessList` key at 0x5eab78. The amount
writer forwards the caller's key, verified as `value` in the parent packet.

## Interpretation and limits

tx.rs models the inferred transaction-kind and fixed-address roles as
distinct leaf calls. Keeping the field writers internal permits rustc to
tail-call the leaf. Taking their addresses in the parent harness instead
left a call and epilogue for the recipient, despite equal length. The
recording leaf stand-ins exercise call order and failure propagation only.
The node's underlying types, leaf behavior, unwinding and full wire output
remain open. The next question is how the keyed input writer at 0x233a820
chooses its human-readable path. No component gate changes.

## Evidence

Change types: non-ui

Proof of change: Seven relocation-qualified functions, 580/661 raw equal bytes,
zero raw-equal functions. All 569 bytes outside the 23 object PC32 and PLT32
fields agree. Fourteen distinct bindings cover six literal objects and eight
callees. All literal bytes and all direct and conditional tail destinations
are checked. There are no referenced jump tables. bodies.bin concatenates
the untouched Rust object sections in record order.

Test results: Three Rust tests exercise both flag settings and each possible
failure position. A second build reproduces both bodies and records. Routing
the transaction-kind path to the address encoder breaks the one-to-one
binding. Changing only the newtype name to `AccessLost` fails literal equality.

Runtime logs: [offline.log](offline.log) records the commands, versions and
negative results. Run in this directory on Linux x86-64 with pyelftools 0.33.
The shared build uses rustc 1.95.0, edition 2021, -O, one codegen unit,
binary crate and object emission. No captured code executes.

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```

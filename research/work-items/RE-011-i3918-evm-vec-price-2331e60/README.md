# RE-011 · #3918 · Legacy and EIP-2930 MessagePack Vec dispatch

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d394344eb`. This packet and fp-evm.json add the two remaining
transaction body calls from the Vec envelope at ELF VA 0x2336410. The
MIT source adapts the [Write models](../RE-011-i3918-evm-tx-write-2331bf0/)
and the [dynamic fee packet](../RE-011-i3918-evm-vec-dynamic-23326f0/).
The latter supplies the build, ELF readers and relocation checks.

## Observations

| Key stored by caller | Call VA | Complete .eh_frame FDE [start,end) | Raw equal | Relocations |
|---|---|---|---:|---:|
| Legacy | 0x23365a8 | 0x2331e60..0x23322e1 | 1,077/1,153 | 22 |
| Eip2930 | 0x2336780 | 0x2332ac0..0x2332ea1 | 922/993 | 21 |

At 0x2331e80 the Legacy count uses the first qword to choose six or
seven fields. After calling the map or array writer, 0x2331ed6 tests
the qword again. Zero omits chainId. Compact output with a nonzero tag
goes directly to the value load. Named output writes the key and tests
a single byte at 0x2331f26. A zero low byte leads to 0xc0 at 0x2332142.
The tests exercise this path with a synthetic tag of 256.

Eip2930 writes 0x88 or 0x98 and always includes chainId. It inlines
chainId, nonce and gasPrice keys. At 0x2332c61 it calls the key helper
for gas, which Legacy writes inline. Both pass the price by reference
to 0x2967e20 and copy each u64 before the call to 0x29feb10.

## Interpretation and limits

A second full-width presence test gave the correct Legacy length but
differed at offsets 0xc6 and 0xc7. A byte test on the named path resolved
both. Cell models the observed reload. There is no evidence that malformed
tags are reachable through a valid Rust Option. Borrowing the price after
the key produced a 944-byte Eip2930 candidate. Taking the borrow first
retained the address across both reserve paths and matched all 993 bytes.

The harness emits inlined bytes and records external events. The trace
sink, opaque value layouts and error types model only the compared calls.
The allocator, nested encodings, unwind metadata, linked image and component
identity remain open. Next compare the envelope itself. No gate change.

## Evidence

Change types: non-ui

Proof of change: Two previously uncovered relocation-qualified bodies,
1,999/2,146 raw equal bytes, zero raw-equal bodies, 1,974/1,974 equal bytes
outside 43 four-byte PC32 or PLT32 operands. All ten direct call targets
and four key sections resolve bijectively. There are no jump tables.
[records.json](records.json) retains bindings, masks, literal bytes,
raw differences and hashes. bodies.bin contains unmodified STT_FUNC bytes.

Test results: Three tests exercise both output modes, nine capacities,
absent and present tags, the zero low byte, key order and each recorded
error. Source variants for tag width, nil marker, key and count fail.

Runtime logs: [offline.log](offline.log) contains exact commands and
outputs. The build uses rustc 1.95.0, edition 2021, binary crate, object
emission, -O and one codegen unit. No captured code runs.

From the packet directory with pyelftools 0.33, run

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```

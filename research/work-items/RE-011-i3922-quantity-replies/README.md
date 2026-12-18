# RE-011 · #3922 · Fallible quantity replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, base 9e91e14daf. How do three synchronous registrations pass
the result of a no-argument read to the quantity response builder?

## Evidence

- Change types: non-ui
- Proof of change: Three previously absent callback FDEs now match the [Rust adapters](harness.rs). [Records](records.json) preserve target and source hashes, differences, relocations, unwind tables and dispatch witnesses.
- Test results: Python 3.12 with pyelftools 0.33 and rustc 1.95.0 on Linux x86-64. Two builds agreed. The borrowed variant produces 493 bytes in each case. Truncation, opcode corruption, a missing relocation and rotating the three read destinations are rejected for every callback.
- Runtime logs: [Offline comparisons, dispatch census and 95 crate tests](offline.log). Static analysis only.

```sh
d=research/work-items/RE-011-i3922-quantity-replies
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3922-net-version/dispatch.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

All addresses are ELF VAs. The [registration records](../RE-011-node115-evm-rpc-identity-batch-4/records.json)
supply the descriptors. The verifier follows both borrowed slots and checks
the consuming shim separately. The read destinations have independent
[lock handler records](../RE-011-i3922-lock-scoped-rpc-handlers/README.md).
Each read has the expected FDE digest and loads its own method string via
a RIP-relative LEA at +31.

| Method | Callback, end exclusive | Consuming shim | Read | Raw equal |
| --- | --- | --- | --- | --- |
| eth_blockNumber | 0x2d00810..0x2d009ef | 0x2dd50d0 | 0x2a21c70 | 436/479 |
| eth_gasPrice | 0x2d011b0..0x2d0138f | 0x2dd5210 | 0x2a2f0d0 | 434/479 |
| eth_bigBlockGasPrice | 0x2d016d0..0x2d018af | 0x2dd6540 | 0x2a25e50 | 434/479 |

For example, 0x2d011e9 calls the ordinary gas-price read with the
context at allocation +16. At 0x2d011fe tag 3 keeps the second word and
inserts a 1 before it. Other tags retain the original six payload words.
The parameter deallocation check at 0x2d01220 precedes the output stores
at 0x2d01244. A zero at +0 and the tagged fields at +16 go to 0x22d6660,
also used by [eth_chainId](../RE-011-i3922-chain-id/README.md).
The callback transfers the incoming extensions and cleans up the
displaced map. The two unwind paths differ in whether the ID still needs
cleanup.

## Reconstruction limits

The [layout model](spec.rs) interprets 3 as success, 1 as owned and the
other tags as errors. It leaves the unused success tail uninitialized
and treats error contents as opaque. An intermediate binding for the
converted fields produced the right extent with a 0xd8 stack allocation.
Constructing the reply directly from the conversion permits stack slot
reuse and matches the observed 0xc8 allocation.

The chain-id build helper uses the static-replies RPC types, batch 4
locked allocator and batch 6 driver. Edition 2021, -O, overflow checks,
16 codegen units, ThinLTO. The unlinked objects match 1,304/1,437 bytes
raw and all 1,293 outside 36 four-byte PLT32 or GOTPCREL fields.
One bidirectional map covers the three callbacks and their shim witnesses.
All three 44-byte exception tables agree. No jump tables, literals or
relaxations in these callback bodies. The read and serializer boundaries
are opaque. No credit for the shims or callees.

The bounded dispatch census drops from 41 absent candidates to 38
(62,105 bytes), including shared code. The full denominator and linked
identity remain open. No gate change. Next, determine how the storage
callback handles two arguments before it invokes its read.

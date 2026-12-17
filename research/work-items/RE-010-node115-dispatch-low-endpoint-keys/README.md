# RE-010 · Shared SendAsset and AgentSendAsset key selection

Issue #3924, action-dispatch. Static Linux x86-64 node #115, linked ELF VAs.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 175afb1e4e3d3a793efea2876eba355d33905c4c plus the adjacent arm 75 packet.

## Observations

The switch at 0x2bdb5b0 references 0x60a080. Arm 69 calls 0x246d020 at
0x2bdb74c. Arm 81 calls 0x2392180 at 0x2bdb800. Both 122-byte guards
check the lengths of three strings before calling the same 431-byte FDE
0x2c36940..0x2c36aef at 0x246d08c and 0x23921ec respectively.

The two DEX calls at 0x2c3696a and 0x2c36994 pass context +0x7c0 and
converge on error propagation at 0x2c369cc when the tag differs from
0x1a2. Only then does the selector test context +0x42ac. A nonzero
byte selects 0x108. Token lookup uses context +0x90. A miss returns
0x107 and an owned string. On success the two optional DEX values and
the pair (4, token index) feed the collector. It writes the resulting
set at output +8 and the caller stores 0x1a2.

## Evidence

All eight fields are signed four-byte ELF relocations with addend -4.
The verifier checks opcodes and destinations on both sides, the Rust
symbols, both sets of GOT entries and independent target call sites.

| Offsets | Kind | Node destination | Peer call |
| --- | --- | --- | --- |
| 44, 86 | GOTPCREL | 0x64e5100 → DEX lookup 0x446ad60 | 0x23993a8 |
| 279 | GOTPCREL | 0x64e50f8 → token lookup 0x46dbba0 | 0x2c09c78 |
| 331 | PLT32 | BTreeSet collector 0x451e890 | 0x2c09cbf |
| 354, 427 | GOTPCREL | 0x64df498 → RawVec handle_error 0x141e264 | 0x2c09fc9 |
| 369 | GOTPCREL | 0x64df480 → _rjem_malloc 0x6355830 | 0x2c09d8a |
| 392 | GOTPCREL | 0x64df508 → GLOB_DAT memcpy | 0x2c09da5 |

Two clean builds agree. One complete FDE, zero raw-identical functions,
one relocation-qualified, zero unmatched. 399/431 raw bytes and 399/399
outside relocation fields agree. [Records](records.json) preserve target
bytes, differences, destinations and hashes. [Rebuilt code](rebuilt.hex)
is the unmodified linked Rust symbol. Controls mutate each call on both
sides and the disable guard. Tests also challenge field definitions, tags
and the collector key.

## Inferences and limits

The key types and collector follow the repository's MIT action-dispatch
checks and transfers modules. The resolver projections come from the
[SpotSend](../RE-010-node115-dispatch-low-spot-keys/README.md) and
[arm 75](../RE-010-node115-dispatch-low-evm-keys/README.md) packets.
Unlike arm 75, these callers resolve both endpoints before checking the
token. The first 431-byte probe with the token lookup in a separate module
differed in the shared error stores. Inlining explicitly gave 433 bytes.
A local helper without an inline attribute produced the observed order.

These projections assume valid token metadata and a populated DEX table.
Original types, metadata storage and exceptional states remain open.
Callees have separate extents and earn no credit. No transfer execution,
unwind or component identity claim. Next examine the admission continuations
of the wrappers at 0x2c0fdb0 and 0x2c1a930.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, GNU objdump
2.42 for inspection, rustc 1.95.0 (59807616e 2026-04-14), edition 2021,
opt-level 3, 16 CGUs, thin LTO, checked overflow, --emit-relocs, vendored
tikv-jemallocator 0.6.0 (two existing cfg warnings). Only the rebuilt tests
execute. [Offline log](offline.log).

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-endpoint-keys
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/spot-build" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_endpoint_keys_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

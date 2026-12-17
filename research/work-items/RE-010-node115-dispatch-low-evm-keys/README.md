# RE-010 · SendToEvmWithData key selector, arm 75

Issue #3924, action-dispatch, Linux x86-64 node #115. Static analysis of
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 175afb1e4e3d3a793efea2876eba355d33905c4c. All addresses are linked VAs.

## Observations

Entry 75 in the 92-way table at 0x60a080 referenced by 0x2bdb5b0
selects 0x2bdb630. The call at 0x2bdb637 passes the payload after the
eight-byte tag to the complete 438-byte FDE 0x23992e0..0x2399496.

* Token length at payload +16 above 100 yields 0x158 and the header
  address. Context +0x42ac rejects with 0x108 before resolution. A failed
  token lookup at 0x2399332 yields 0x107 with a copy of the input.
* Only successful resolution reaches the second length check at 0x2399340.
  A DEX name longer than 100 bytes gives 0x158 and payload +48. The DEX
  lookup at 0x23993a8 takes context +0x7c0 and the borrowed name. A tag
  other than 0x1a2 routes to the 112-byte error propagation at 0x239941e.
* On success the collector receives the optional DEX, a 2 at stack +16,
  and a token key with tag 4 and the saved index. The result tag is 0x1a2.

## Evidence

The [earlier partial probe](../RE-010-node115-evm-key-selector-23992e0/README.md)
matched 99 of 109 instructions. This source keeps the token lookup and the
iterator collector in separate modules as in the
[SpotSend rebuild](../RE-010-node115-dispatch-low-spot-keys/README.md).
That recovers the order of the four error stores, register allocation and
early output address calculation with the ordinary rustc pipeline. No IR
changes or placement. The iterator uses chain(None) for the exhausted slot.

The verifier uses the following signed four-byte ELF fields with addend -4.
It checks the linked symbol or import and the target call opcode, displacement,
GOT binding where applicable and a second #115 reference per destination.

| Offset | Kind | Node destination | Peer call |
| ---: | --- | --- | --- |
| 84 | GOTPCREL | 0x64e50f8 → token lookup 0x46dbba0 | 0x2c09c78 |
| 144 | GOTPCREL | 0x64df480 → _rjem_malloc 0x6355830 | 0x2c09d8a |
| 171 | GOTPCREL | 0x64df508 → GLOB_DAT memcpy | 0x2c09da5 |
| 202 | GOTPCREL | 0x64e5100 → DEX lookup 0x446ad60 | 0x2c3696a |
| 258 | PLT32 | BTreeSet collector 0x451e890 | 0x2c09cbf |
| 434 | GOTPCREL | 0x64df498 → RawVec handle_error 0x141e264 | 0x2c09fc9 |

Two independent builds agree. One complete FDE, zero raw-identical functions,
one relocation-qualified, zero unmatched. 414/438 raw bytes and 414/414
bytes outside fields agree. [Records](records.json) contain the raw target,
mismatch positions, masks, helper hashes and source hashes.
[Rebuilt code](rebuilt.hex) contains the unchanged linked Rust symbol.
The controls redirect each call on both sides and change the DEX limit.
Python tests also substitute symbols and field definitions and mutate tags.

## Inferences and limits

The types adapt the MIT action-dispatch key declarations, the previous
probe's iterator and the [optional DEX lookup contract](../RE-010-i3920-dex-registry-ownership-name-result-flow/README.md).
The metadata model assumes valid resolved tokens and a populated DEX table
with visible names. It models exact "spot" as absent and an empty name as
the first row. The original metadata layout, malformed-state behavior and
other errors remain open. Helper extents differ and earn no credit. Only
this selector is claimed. Execution, other copies, unwind data and identity
remain open. Next examine the two-endpoint selector at 0x2c36940.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, GNU objdump
2.42 for inspection and rustc 1.95.0 (59807616e 2026-04-14). Edition 2021,
opt-level 3, 16 CGUs, thin LTO, checked overflow, --emit-relocs, vendored
tikv-jemallocator 0.6.0 (two existing cfg warnings). Only the reconstructed
tests execute. [Offline log](offline.log).

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-evm-keys
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/spot-build" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_evm_keys_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

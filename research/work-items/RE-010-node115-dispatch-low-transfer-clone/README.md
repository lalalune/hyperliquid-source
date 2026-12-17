# RE-010 · Transfer payload clone at 0x5133830

Issue #3924, action-dispatch. Base b21e8892340bb27fb1fa952331a882cd707e02fa.
Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF VAs. Static analysis only.

## Observations

The FDE [0x5133830, 0x513393f) reads lengths at +16 and +40.
Each nonzero length yields a separate allocation and copy from the pointer
eight bytes before the length. Each output capacity equals its length.
The zero cases leave a pointer value of one. The function also saves byte
+68 before allocation and copies bytes +48 through +67. On unwind after the
first clone it tests that first length before sized release and resumes.
A direct call xref at 0x51f5e9c lies outside this partition. Its enclosing
body is excluded.

## Inference and comparison

[main.rs](main.rs) models two strings, a 20-byte account and a flag.
The field names follow the MIT [SubAccountSpotTransferAction reconstruction](../RE-010-i3912-action-traits-clone-debug/harness/action_traits_crate/src/payloads.rs).
The original type and action attribution remain inferred. This is the
lower-address clone lead in #3924. No other copy supplies comparison bytes.
Concurrent change 166a594cb0 registered this FDE under action-wire as
`node115-xcopy-5133830`. That comparison reuses a prior body. This packet
checks a fresh link including the GOT and PLT bindings. No new credit.
A function pointer probe returned the output address and took 274 bytes.
A direct caller and plain fields gave 271 bytes with a different store order.
Using distinct account and text types gave the observed order.

Two clean linked builds agree on the symbol, call fields and destination
hashes. One complete FDE, zero raw-identical functions, one relocation-qualified,
zero unmatched. 239/271 raw bytes agree and 239/239 outside eight four-byte
fields agree. [rebuilt.hex](rebuilt.hex) contains the unchanged linked Rust
symbol. [records.json](records.json) retains target bytes, all differences,
field kinds, addends, destination bindings and source hashes.

## Evidence

All addends are -4. The verifier checks the emitted ELF relocation records,
then decodes each call opcode and displacement independently on both sides.
It follows RELATIVE slots to named functions, GLOB_DAT to memcpy and the
PLT jump to its JUMP_SLOT. The stripped node has independent peer calls and
[allocator](../RE-002-node115-jemalloc-source-link/linked-comparison.json)
and [RawVec](../RE-001-node115-reserve-growth/comparison.json) symbol evidence.

| Field offsets | Kind | Node destination | Peer site |
| --- | --- | --- | --- |
| 59, 115 | GOTPCREL | 0x64df480 → _rjem_malloc 0x6355830 | 0x2c09d8a |
| 86, 140 | GOTPCREL | 0x64df508 → memcpy | 0x2c09da5 |
| 221, 235 | GOTPCREL | 0x64df498 → handle_error 0x141e264 | 0x2c09fc9 |
| 259 | GOTPCREL | 0x64df4a0 → _rjem_sdallocx 0x635de30 | 0x2c002a0 |
| 267 | PLT32 | 0x63f0a50 → _Unwind_Resume | 0x2c09fe2 |

The local malloc and sdallocx symbols span 178 and 152 bytes versus 194
and 165 in #115. This comparison covers the calls only. Callee bodies,
exception tables, the enclosing action and component identity remain open.
No gate change. Next check whether the nearby 0x5133380 clone has the
same map element types as its proposed reference.

## Reproduce

Python 3.12.3, pyelftools 0.33, GNU objdump 2.42 for inspection.
rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, 16 CGUs,
thin LTO, checked overflow, --emit-relocs, vendored tikv-jemallocator 0.6.0
(two cfg warnings). Only the rebuilt Rust tests execute. The verifier
redirects every call on each side and changes the first length offset.
Tests also swap calls, corrupt field metadata and exercise empty strings,
spare capacity and both flag values. See [offline.log](offline.log).

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-transfer-clone
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/spot-build" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_transfer_clone_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

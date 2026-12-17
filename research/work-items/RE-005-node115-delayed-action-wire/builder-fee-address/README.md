# RE-005 · approveBuilderFee address and nonce

Base 25afd83d6eb1256913cc39ac42958bb3cf647c44.
Linux x86-64 node #115 action-wire, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in src/node115-signed-action-four-field/src/string_record.rs.

## Reproduce from the repository root

```sh
s=src/node115-signed-action-four-field
w=research/work-items/RE-005-node115-delayed-action-wire/builder-fee-address
python3 "$w/compare.py" | diff - "$w/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path "$s/Cargo.toml" $opt; done
(cd "$w" && sha256sum -c MANIFEST.sha256)
```

Offline only. Versions in tests.log and offline.log. Uses adjacent
wei-record-dispatch/check.py and usd-send-withdraw/replay.py for static
ELF extraction, FDEs and Rust builds (rustc -O --edition=2021 with
string-record-bodies/probe.rs). Cargo.lock unchanged. No node execution.

## Evidence

Change types: non-ui

Runtime logs: offline.log includes the dispatch prefix, selected arm,
full body and helper disassembly with bytes. ELF VAs use file offset
VA minus 4096 for code and VA for rodata. The first 128 RE-015 stream
cases use successful writes with actual dispatcher literals inserted
at the pool tail. Each Rust result including prefix is checked against
static x86 interpretation via tools/re015_signed_action_rmp_115.py
and its model. Allocation and memcpy are modeled. The last line gives
counts and SHA-256 of newline-separated hex outputs and rejection markers.

Proof of change: Base rejected 0xbc. Dispatcher 0x2bcbbf0 subtracts
0x86. Slot 54 at 0x6096b4 selects 0x2bcdf86, advances eight bytes
and calls [0x240ba90,0x240bead).
Relative to that advanced pointer, maxFeeRate uses +8/+16, chain ID
+24, nonce +56, builder +64 and chain +84. Minimum read extent
including tag is 93. The call at 0x240bcdc reaches [0x24a5850,0x24a58c2).
Its indirect call loads [0x64e4d08], a RELATIVE relocation to
[0x2eabb50,0x2eabcde). Capacity 42, input length 20 and zero trim flag
preserve both digits of every byte after 0x. The lowercase table is
at 0x455d40. The nonce call at 0x240bd12 follows the builder field.

Test results: 14 passing tests in each profile, up from 13. All 256
outputs matched including 128 with nineteen leading zero address bytes
and final af. All 768 bad chain, truncation and overrun controls rejected.

## Limits

Snapshot checks are adapter policy. No native error, allocator, compiled
identity, general relocation or signature claims. No masks, registrations
or gate changes. Next check agentName absence at 0x2d3df10.

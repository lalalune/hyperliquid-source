# RE-005 · approveAgent optional name and address ordering

Base 7dd8555d5de7bf0e59d059cd51f09ba5162d98e8, fast-forwarded to
cae734500d4241bf47cbf27404a8949874138fa2 with changes intact.
Linux x86-64 node #115 action-wire, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in src/node115-signed-action-four-field/src/string_record.rs.

## Reproduce from the repository root

```sh
s=src/node115-signed-action-four-field
w=research/work-items/RE-005-node115-delayed-action-wire/agent-name-niche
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

Proof of change: Base rejected 0x87. At 0x2bcbbf0 subtracting 0x86
selects slot 1 at 0x6095e0. Arm 0x2bcd12f skips the action word and
calls [0x2d3df10,0x2d3e39b) at 0x2bcd194 with approveAgent.
Offsets after that word are chain ID +24, nonce +56, address +64
and chain +84. The read extent including the word is 93 bytes.
The address precedes the optional name on wire. At 0x2d3e13d the
indirect call uses capacity 42, length 20 and trim flag zero via
0x64e4d08. See adjacent builder-fee-address for relocation, formatter
bytes and the comparison driver reused here.

At 0x2d3df49 rbp receives 1 << 63. After the map key at 0x616964
(or skipping it in array mode), equality at 0x2d3e17d takes the
nil path through [0x226a3b0,0x226a412), writing c0 at 0x226a3c4.
Only inequality reaches the +8/+16 span loads at 0x2d3e1be.
The optional String interpretation is inferred. No capacity validity
claim is made for malformed records.

Test results: 15 tests passed per profile, up from 14. Builder replay
unchanged. 863/863 outputs matched across both modes including 128
absent names with poisoned span words, 128 empty, 512 at lengths
31/32/255/256 and 95 original present spans. Adapter rejected 863
truncations, 863 invalid selectors and 735 span overruns. make verify
passed. make catalogue-check on both bases reported
`Stale catalogue: README.md; run make catalogue`. Shared files untouched.

## Limits

Snapshot validation is adapter policy. No allocator, native error,
signature or compiled identity claim. No normalization masks, registrations
or gate changes. Next trace the abstraction field helper at 0x24596c0.

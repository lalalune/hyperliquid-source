# RE-001 #3906 · Which IDs reach the margin table map?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. Reference 98d620e7ae. No target or candidate execution.
The two L1Map visitors are the only proposed windows.

## Evidence

| Format | Caller and call site | Full FDE range | Raw equal | Outside fields | Fields |
|---|---|---|---:|---:|---:|
| MessagePack | 0x32bb470 at 0x32bb5a5 | [0x37426b0, 0x3742b27) | 1070/1143 | 1067/1067 | 19 |
| JSON | 0x3caac10 at 0x3caae42 | [0x375da20, 0x375dc96) | 573/630 | 566/566 | 16 |

The MessagePack path passes MarginTableId at 0x7d251f. Its initial
capacity bound 0x38e3 is floor(1 MiB / 72), consistent with a 72-byte
row. The empty case branches at 0x37426e3. The value reader 0x3349dc0
returns to a discriminant check at 0x3742816. On success the visitor
passes the decoded table to slot 0x64e4ce8 at 0x374285d. The JSON
value seed 0x3f4a540 calls 0x40ff620 (description, margin_tiers,
collateral_token) and uses that same slot at 0x3f4a608. The slot
resolves to 0x3896d80, the snapshot conversion studied in
RE-007-node115-margin-table-snapshot-load.

Both visitors grow through 0x43bc2f0 and collect via 0x3cb6450.
Failure of collection branches to the duplicate key diagnostic
(0x79dce8) at 0x37429cd and 0x375dbf4 respectively. A pending value
drops via 0x36de940 on growth unwind. The vector drops via 0x36d22b0.
Redirecting either pending value call to the valid vector entry still
passes masking but fails operand checks.

## Key inference and control

A zero-permitting u32 newtype matches both the JSON map body and
0x3f4c8f0, its 182-byte key decoder, outside fields. The next call at
0x3f4c92e distinguishes it. At 0x3ef32a0 the NonZeroU32 number reader
matches 376/419 raw and all 375 bytes outside 11 fields. The u32
reader is only 390 bytes. The control also changes the MessagePack map
from 1143 to 1173 bytes.

At 0x3ef33a3 and 0x3ef33c5 the integer paths add -2^32 with 64-bit
wraparound and compare unsigned against 1 - 2^32. The accepted branch
stores the 32-bit ID at 0x3ef33db. This selects
1 through 4294967295. Replay checks the instructions and evaluates
-1, 0, 1, the maximum and its successor. This restriction belongs to
decoding. A map builder can accept an already constructed zero in a
raw layout probe without establishing that it decodes from JSON.

## Implementation and comparison

The MIT Rust harness uses L1Map and MarginTableId from the pinned
RE-008-alt-oracle-hip3-template library. The visitor follows
RE-001-node115-foundation-json-level-rows. A derived From conversion
produced a 1207-byte MessagePack visitor with an extra 56-byte move.
Adapting the consuming conversion from RE-007-i3916-risk-margin-reader-274f2a0
keeps the result in one slot. The success arm takes both allocations
before constructing the tier index. The failure arm moves out the
decoder error. Successor bounds come from snapshot order before a
stable sort and last-wins deduplication of equal lower bounds.

Two clean builds yield identical comparisons. Zero raw-equal functions,
1643/1773 raw bytes, 1633/1633 outside 35 actual four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. bodies.bin holds unlinked
STT_FUNC bytes. census.json records differences, hashes, operands,
resolved destinations, symbol names, helper comparisons and LSDA.
CFI comparison excludes address fields (personality, CIE reference,
initial location and LSDA pointer). Check the personality slot,
exception tables, constant bytes, GOT bindings and resume PLT
separately. A shifted body and opcode corruption fail comparison.
Every altered field fails the destination check. offline.log records
two-build replay, the key control and the selected caller edges.

## Reproduce

From repository root with fresh output paths on Linux x86-64, rustc
1.95.0 (59807616e, LLVM 22.1.2), GNU c++filt 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. build.sh selects locked offline
release ThinLTO, v0 symbols, overflow checks, 16 codegen units and
five jobs.

```sh
p=research/work-items/RE-001-node115-foundation-margin-table-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/margin19-1
bash "$p/build.sh" work/margin19-2
bash "$p/control.sh"
python3 -B "$p/replay.py" work/margin19-1 work/margin19-2 \
  --control work/margin-u32-control/out >work/check19.log
cmp "$p/offline.log" work/check19.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

The two formats have distinct compiled functions and target extents.
No helper or twin earns additional credit. The growth, collector,
vector cleanup and JSON value seed qualify outside their own fields.
The MessagePack value reader (6739 vs 6813), conversion (733 vs 315),
Vec drop (180 vs 372) and value drop (74 vs 203) differ in length.
Their transitive destinations, data, vtables, original source types,
unwind graph and whole-ELF identity remain open. Next compare the tier
wire fields inside 0x3349dc0. No gate requested.

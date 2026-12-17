# RE-001 #3913 fees | FeeRateMapSerde expecting

Can the three open PC32 references in RE-001-i3913-fees-expecting-and-business-refs
be placed without reading their displacements? Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
reference f6f8fed12c0159bc641db2326aa7c7d1a3cc7b50. Static only.

## Reproduce

From repository root with Python 3.12.3 and the project FDE indexer, run

```sh
make fde-index
p=research/work-items/RE-001-node115-fees-feeratemap-order
(cd research/work-items/RE-001-node115-first-party-byte-census && sha256sum -c MANIFEST.sha256)
python3 "$p/check.py" >work/fees-replay.log
cmp work/fees-replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/verify_imports.py
```

## Evidence

The replay zeros the three complete 25-byte windows in its analysis copy.
It scans the digest-pinned .text FDE index for the same indirect formatter
instruction shape. It retains groups with three formatters and three literal
occurrences in .rodata under the four name prefixes in check.py. [Raw
results](offline.log) include every control and original body hash.

Two related layout constraints agree. In 17/18 groups increasing code order
uses strictly increasing literal copies. Separately, split the control code
and referenced data addresses independently at the midpoints of their two
largest gaps. The resulting range numbers agree for 52/54 references.
Leaving each group out preserves its range assignments. Both misses involve
UnvalidatedKeyword, whose two longer prefix matches inflate its candidate
count. All three of its references share one address. This is an empirical
layout prediction, with no general assumption of unique literal ownership.

Each held-out range has one candidate and strict order permits one of 27
assignments including reuse. ELF VAs follow, with .text file offset VA
minus 0x1000 and .rodata file offset equal to VA.

| Complete FDE start | Predicted string VA | PC32 bytes at +14 |
|---|---|---|
| 0x2772fb0 | 0x5f6899 | d738e8fd |
| 0x36cd3f0 | 0x79cd41 | 3ff90cfd |
| 0x5616890 | 0x929531 | 8f2c31fb |

## Implementation and comparison

Reuse the archived rustc 1.95.0 exp_233 implementation in
`src/node115-first-party-byte-census/src/expecting_wave3.rs` and its three
census records. The prior identification of the message is input. Only
copy selection is predicted. The LEA supplies RSI, EDX holds 28 and the
tail jump uses the indirect writer slot at +24. Encode S minus (start + 18)
in the compiler's zero field before comparison. No masks. All three original
SHA-256 values verify, raw equality rises from 0/3 to 3/3 (63 to 75 of 75
bytes), with zero normalized-only or unmatched windows after placement.
All six alternative copies and twelve single-bit corruptions fail. Clearing
each field recovers its archived source body.

## Limits

No fresh build, new Rust semantics, registry edit or gate claim. FDE ranges
do not establish all entries. Linker provenance, callers and concrete writer
implementations remain open. Next trace the writer vtables at these sites.
The repository-wide `python3 tools/verify_packets.py` failed on the unrelated
pre-existing tools/catchup_initial_state_115.py digest at the reference commit.

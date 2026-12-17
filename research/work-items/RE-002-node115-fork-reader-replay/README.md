# RE-002 · Rust archive replay for node #115

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issues #3929 and #3906. Static inspection and offline compilation only.

## Which complete compiler functions survived integration?

At `118b068f9dd3a61623f28c03ee468ddc3e280590`, the registry omitted
179 disjoint functions in the JSON and fork probes. All 179 raw sections
differ from the node. All 128,469 bytes outside 3,714 relocation fields
agree. The original compiler zeros are unchanged. No exact functions,
placements or acceptance gates are added.

| Registration | Functions | Extent | Equal before relocation | Fields |
| --- | ---: | ---: | ---: | ---: |
| JSON reader and cleanup objects restored | 173 | 140,379 | 126,364 | 3,656 |
| Fork probes and BTree search restored | 6 | 2,946 | 2,755 | 58 |
| Earlier SmallMap owners retained | 25 | 14,802 | 13,547 | 331 |
| Prior drop wrapper owners checked | 30 | 1,406 | 1,190 | 60 |

Of the 179 restored ranges, 112 are vendored, 50 are rust-core, three
are rust-alloc and 14 have their original component attribution.
The [row ledger](comparisons.tsv) lists the archived ID, registered ID,
source and target digests, raw count and literal count for each address.
The underlying compiler archives and original roles remain unchanged.

The [trading-state probe](../RE-010-alt-trading-state-json-trackers-and-value/)
landed in 7bf088488885. Merge e78688281e6a kept the file but lost its
registration. A separate [SmallMap probe](../RE-001-node115-foundation-smallmap-content-wave5/)
landed in c18b94ff36f3. At all 25 common addresses the source bytes,
target extents and relocation offsets, widths, kinds and addends agree.
One is a Serde JSON helper at 0x1dd6d10 and 24 are map visitors. The
compiler evidence cannot distinguish the exact monomorphization from
these bytes. Keep those owners and register only the 173 disjoint
records from the original 198. The original shard remains a complete
reference for the two builds.

The [first](../RE-002-i3929-zforks-byte-matches-wave5/) and
[second](../RE-002-i3929-zforks-byte-matches-wave6/) fork probes
reproduced all six functions, including 0x5bd51a0 and 0x35bdb30.
Adding their two missing shard references initially failed
`make catalogue` with `ValueError: Relocation record belongs to another window`.
The per-record check requires source_offset and source_body_sha256.
The probe exporters used offset and body_sha256. They now also emit
the two required keys from the same offset and compiler bytes.
Both unmodified Rust builds and all negative controls replayed.
No catalogue check was relaxed.

The 16 original wrapper rows were absent again after 91bebcc819,
despite the earlier restoration in #11326. Merge 118b068f9d restored
them alongside 14 new buffer drops. These 30 rows are controls.
Their 60 fields remain open. The [focused test](../../../tests/test_fork_reader_replay_115.py)
checks all 234 full .text FDEs, rejects an opcode change per function,
and verifies the evidence is still reachable through the registry.
No normalization is applied to the raw comparison.

## Reproduction

Use the original offline Rust 1.95.0 build commands in the linked
packets. Both trading-state features were built with independent empty
Cargo homes and locked dependencies. Pyelftools 0.33 is required for
the JSON replay. Compiler profile and source identity outside the
tested paths remain open. See the [offline results](offline.log).

```sh
python3 -B -m pytest -q tests/test_fork_reader_replay_115.py tests/test_alt_trading_state_json_w2_115.py tests/test_zforks_byte_matches_wave{5,6}_115.py
make verify catalogue-check
```

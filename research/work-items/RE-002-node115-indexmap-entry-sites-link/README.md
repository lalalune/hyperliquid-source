# RE-002 · IndexMap entry and lookup calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The public [probe](../RE-002-node115-indexmap-raw-groups-link/probe.rs)
reproduces four complete FDEs. Agreement rises from 645 to 681 bytes after
ten independent placements. The four existing IDs retain their Wave 3 and
Wave 5 provenance. No helpers or additional ranges are counted here.

| Start | Bytes | Method | Bucket bytes | Hash | Find |
| --- | ---: | --- | ---: | --- | --- |
| 0x2b6e6b0 | 157 | entry | 96 | 0x2b6e540 | 0x26fe6d0 |
| 0x4717070 | 210 | get | 40 | 0x4717440 | 0x3ee63c0 |
| 0x47177c0 | 157 | entry | 56 | 0x4717440 | 0x3ee6c20 |
| 0x4ef49e0 | 157 | entry | 96 | 0x4ef4560 | 0x4eff000 |

## Evidence and limits

The [report](linked-comparison.json) preserves the candidate sets, the
outside transfers and the selected compiler symbol for each wrapper.

* Entry bodies and relocation offsets coincide across specializations.
  Decode every other FDE calling a measured entry. The very next transfer
  passes the entry to a consumer multiplying an index by 56 or by three
  followed by a shift of five. Each consumer agrees on one stride.
  Match that arithmetic in the compiled hashbrown lookup.
* The sole direct caller of the lookup checks for a null result and
  reads its first word. Use the shared-reference hypothesis. Its compiler
  section calls a five-word bucket search and references map.rs at
  line 762, column 26. The disjoint FDEs immediately bracketing this
  reference select the same descriptor. A separately resolved panic
  import supplies the GOT slot.
* Use the nearest compatible 20-byte [hash](../RE-002-node115-indexmap-hash-calls-link/)
  and test a locality hypothesis for duplicate searches. Across the seven
  possible search destinations, 133 outside call pairs have a preceding
  hash in the same FDE within 96 bytes. Filter by hash and stride. The
  three nearest distinct caller FDEs agree for each wrapper. In particular,
  one remote FDE uses 0x3ee64f0 with the same hash as 0x3ee6c20. The
  three closest callers of the latter bracket 0x47177c0.
* No measured operand contributes to those choices. Only the compiler
  fields are masked when locating helper candidates. Final comparison
  covers all bytes. All 36 other hash, lookup and descriptor placements,
  all ten eight-byte shifts, and a single bit flip at each of 681 offsets
  fail. The [residual report](partial-comparison.json) is empty.

An original Rust type, original package version and project-wide linker
layout cannot be inferred from these matches alone. More caller evidence
is needed for the other duplicate searches.

## Offline replay

Follow the [raw table replay](../RE-002-node115-indexmap-raw-groups-link/README.md#offline-replay)
for Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Use the
same build outputs and variables, once per fresh build root. Do not
execute the node or the probe.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-entry-sites-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/probe"
```

The [offline log](offline.log) contains both unmasked reruns.

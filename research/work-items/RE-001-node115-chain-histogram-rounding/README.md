# RE-001 • Chain histogram rounding in the storage dependency

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9abcf825a68d8c496e7ffd23fd390d5fea3aa0c5` includes #8992.
Its chain report could not reproduce the bucket bar or cumulative field
at two binary64 rounding boundaries. The Stats shard percentile tests
are an adjacent control. This changes only the chain report model and tests.

## Observations

[Offline log](offline.log) records the static ELF VA excerpts and results.
For the full contexts see [the family packet](../RE-001-histogram-stats-family-115/renderer.txt)
and [the host](../RE-001-chain-histogram-snapshot-115/README.md).
The call at `0x606007d` reaches `0x606bc90`, which calls `0x606b6f0`
at `0x606bcb0`. The renderer divides 100 by the count at `0x606b93b`
before multiplying the bucket and running counts at `0x606b996/99f`.
For the bar it divides by 5, adds 0.5 and truncates at `0x606ba24/2c/42`.

- With 145 empty and 87 length-two chains, the first product is
  62.49999999999999 percent. It produces 12 marks. Multiplying first
  gives 62.5 and 13 marks. Both percentages print as 62.500.
- For 10 empty, 5 length-two and 177 length-three chains, the second
  running total is 15. The product is 7.812500000000001 and prints as
  7.813. Multiplying first gives 7.8125 and prints as 7.812.

## Reproduction

From the repository root on Linux x86-64 with Python 3.14.10 and GNU
binutils 2.47, use the following commands. For the negative control
use the base tool in a scratch copy with the new tests.

```sh
make fde-index
node=artifacts/node/115/hl-node
sha256sum "$node"
for pair in '0x605feb0 0x6060199' '0x606bc90 0x606bcd3' '0x606b6f0 0x606bc8d'; do
  set -- $pair
  objdump -d -M intel --start-address="$1" --stop-address="$2" "$node"
done
readelf -SW "$node" | grep .rodata
python3 -IB tests/test_chain_histogram_snapshot_115.py
python3 -IB tests/test_statistics_shard_record_115.py
python3 -IB tests/test_histogram_stats_115.py
```

The constant VAs equal file offsets in this ELF's .rodata. Read them
as little-endian doubles. Two added checks fail on the base. All 287
chain checks pass with a shared per-count scale. These are static
observations and an inferred Python replay for ordinary finite counts.
No captured code ran. No Rust identity, new matching windows or gate
credit is claimed. Large counter wrap and exceptional formatting
remain outside the comparison.

# RE-010 #3925 · In-place child settings index reclamation

Vaults on Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 6c61059f81d7e902726537b831477c172b5037ff. MIT.

## Reproduce

Run at repo root with Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0.
Only the independent std Rust model executes natively.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-index-reclaim
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

[Replacement](../settings-index-growth/README.md) tested full live tables.
[This replay](check_reclaim.py) starts at ELF VA 0x26f6360 with zero
growth left, live rows and deleted controls. The incoming hash selects
an empty lane to force the reserve call at 0x26f64ac via 0x64e63e0.
[Raw output](offline.log) includes FDE digests, instruction bytes and
the full restored allocation at 0x26f64b2 before the pending insertion.
Success lines give bucket count, live lanes, incoming home, store sites,
query count and allocation hex. Stops give count, length, bad lane if
any, stop VA, store sites and control hex.

* For 16, 32 and 64 buckets with 6, 13 and 27 live entries, respectively,
  the original allocation survives. One more live entry reaches the
  allocation call at 0x3ed8db2 in each case. The replay stops there.
* Within [0x3ed89a0,0x3ed9141) the loop loads the cached hash at
  rows + 256*index + 224. The observed paths retain a lane (0x3ed8ba5),
  swap with a pending lane (0x3ed8cf4) or move to empty (0x3ed8d47).
  A synthetic out-of-range index equal to length in lane 14 reaches
  0x3ed9050 directly. In lane 30 it reaches that stop after a swap.
  The descriptor and rows survive both cases but the controls differ.

## Comparison and limits

Two builds of the [existing Rust model](../reverse-reclaim/reclaim.rs)
agree. To isolate the common bucket algorithm, each native 256-byte
row supplies just its cached hash to the model's 48-byte input with
40 zero bytes. The interpreted code reads the original native rows.
13/13 complete restored buffers match, including stale bucket contents
and mirrored tags. After append, 95/95 calls to 0x4716f00 agree on row
address or absence. Mutating the stride or cached hash offset diverges.

Three exact PCMPGTB encodings use packet-local signed byte comparisons
with a checked zero left operand. Hash outputs and memory primitives
are supplied. Synthetic table histories do not establish deletion
reachability. No native code comparison, masks, registration or gate.
Next test simultaneous index and row exhaustion through the last
failed row resize after index replacement.

# RE-012 #3911 | What does TCP timing growth release on unwind?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d434afef96f4b893b119f5d624694d64a53ef980. Static ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Records](results.json) extend [growth](../../RE-002-node115-hashbrown-timing-growth-link/README.md), which already closes 0x47649a0 but excluded its 469-byte stream candidate. The 2952-byte sampler variant remains a negative.
- Test results: Both builds agree. The lower inline threshold produces 300 bytes. All 31 shifted operands and 551 one-bit changes to placed bytes fail in each replay.
- Runtime logs: [Offline log](offline.log). No captured execution or file operations by the probe.

## Reproduce

Use the two locked dependency builds from [getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
At repository root with rustc 1.95.0, Python 3.12 and GNU readelf run

```bash
p=research/work-items/RE-012-node115-lz4-timing/window-release
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The observer at 0x47637b0 releases streams at +152 and +328. Calls at
0x4763805 and 0x476382d and the tail jump at 0x476381b all reach the same
optional stream cleanup. The present writer at +72 obtains the lazy file,
flushes and drops any error. Its buffer at +96 owns a vector and file
descriptor at stream+124. On unwind the buffer and registration have separate
cleanup functions. The directory precedes registration in release order.

[Independent projection](window.rs) uses the reconstructed Registration,
Vec, String and File drops. Three non-inlined boundaries stand for the
[writer, flush](../../RE-001-node115-foundation-stream-release/README.md)
and registered BufWriter drop. Their stub bodies are excluded. Registration
and allocator slots are checked against ELF relocations and close against
its GLIBC import. The error destructor uses its registered address, not
the smaller local body. The unused fields, private types, LSDA, nested
implementations and full unwind behavior remain unproven.

Scan equal-length FDEs using actual RELA S+A-P with zero input fields,
no masks. Select nearest complete buffer and registration matches to the
prior stream VA, then require the whole parent to agree. Those helpers
have five and 31 copies respectively. Only this parent hits for this
layout. Proposed rust-core transport registrations in [placed.hex](placed.hex)
use decoded byte offsets. No first-party or full gate credit.

| VA | Label | Offset | Raw | Placed |
|---|---|---:|---:|---:|
| 0x4763840 | registration drop | 0 | 63 | 79/79 |
| 0x4763620 | optional buffered file drop | 79 | 80 | 103/103 |
| 0x4763890 | optional daily stream drop | 182 | 287 | 369/369 |

Next compare the shorter release form at 0x4770830.

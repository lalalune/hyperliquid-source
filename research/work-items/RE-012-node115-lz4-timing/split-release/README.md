# RE-012 #3911 | Where does IP admission release its timing writer?

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 08af4b48ec8b54e33bba386508657179fec8f7fd. Static ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Records](results.json) close the short stream form excluded in [growth](../../RE-002-node115-hashbrown-timing-growth-link/README.md). The earlier 469-byte candidate is preserved there.
- Test results: Two builds agree on all four functions. Each rejects 32 field shifts, 577 one-bit mutations and substitution of either corresponding helper from the TCP codec table.
- Runtime logs: [Offline log](offline.log). No captured execution.

## Reproduce

Use the locked builds at [getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
Run at repository root with Python 3.12, Capstone 5.0.7, GNU readelf and rustc 1.95.0.

```bash
p=research/work-items/RE-012-node115-lz4-timing/split-release
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Decode from the IP semaphore constructor FDE at 0x47710e0 through its
call at 0x47715e2 to the registered observer destructor 0x4770650.
Its calls at 0x47706a5 and 0x47706cd and tail jump at 0x47706bb select
the short optional stream form. The present branch passes stream+72
to 0x4770570. This writer obtains and flushes the file even when its
buffer was absent on entry. Cleanup can release the optional buffer
on unwind and the outer caller releases the directory and registration.

[Probe](split.rs) retains a separate writer drop from the
[shared projection](../window-release/window.rs). The 225 inline
threshold makes a 132-byte writer. At 250 the original buffer and
registration compiler bytes and hit lists recur. Use the matches
nearest this stream, then scan every same-size FDE for the writer
and finally its parent. Each has one hit for those bindings. Apply
only signed S+A-P relocations at zero compiler slots, no masks.
Per-body source_sha256 covers the expanded include. Inputs are
also hashed separately. The three opaque external operations and
slot checks have the same scope as [before](../window-release/README.md).
No claim for their bodies, constructor identity, landing pad tables,
original source types, runtime I/O or a complete transport gate.

Proposed rust-core transport registrations in [placed.hex](placed.hex)
use decoded offsets. All are compiler drop glue. No first-party credit.

| VA | Label | Offset | Raw | Placed |
|---|---|---:|---:|---:|
| 0x47706e0 | registration | 0 | 63 | 79/79 |
| 0x4770030 | optional buffered file | 79 | 81 | 103/103 |
| 0x4770570 | writer | 182 | 163 | 213/213 |
| 0x4770830 | optional daily stream | 395 | 146 | 182/182 |

Next isolate which observer construction effects are missing from
the 902-byte IP semaphore probe against the 1402-byte constructor.

# RE-012 #3911 | Which suspended states own the scheduler handle and timer?

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 3805bc880304212c5ede7934e7858375fab1deba. ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: Two matching builds per probe, 270 byte mutations, 12 shifted bindings and reversed Arc targets rejected. Each layout has one hit among 173 equal-length text FDEs with both Arc orders tried.
- Proof of change: [Records](results.json) extend [observer startup](../observer-box/README.md) through its allocation unwind call at 0x15d31a1 and table 0x64014a8. Table 0x64012e8 provides an independent smaller layout control from the [LU consumer analysis](../../RE-001-node115-lu-vtable-consumers/README.md).
- Runtime logs: [Offline replay](offline.log). Static comparison only. No binary or async task execution.

## Reproduce

From root use both locked tcp-reports builds in
[getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
Each probe uses their Tokio 1.52.3 rlib via rustc +1.95.0
--edition=2021 -O --emit=obj --crate-type=lib.

```bash
p=research/work-items/RE-012-node115-tcp-reports/observer-drop
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and comparison

Both compiler builds with direct Tokio Sleep emit 37-byte drop functions.
They reproduce the three suspension tests and then delegate to Sleep.
The second model keeps Tokio Handle and exposes the separate timer
cleanup boundary. Its outer destructors match all bytes after placing
the six compiler fields each, without masking. Proposed [placed.hex](placed.hex)
registrations follow.

| Task | FDE | Offset | Raw | Placed | Required tags (all 3) | Handle | Timer |
|---|---|---:|---:|---:|---|---:|---:|
| Observer | 0x15d9ca0..0x15d9d27 | 0 | 115 | 135 | 160,152,144 | 32 | 48 |
| Companion | 0x15e04b0..0x15e0537 | 135 | 111 | 135 | 152,144,136 | 24 | 40 |

In particular the fresh observer has tag zero at 160. Allocation
failure drops no suspended resources. With all three tags equal
to three the handle variant selects the atomic decrement path.
Only the final reference reaches the associated slow call. Both
normal and exceptional paths release the timer at 0x15df190.
Replay checks all 136 bytes against the prior [Tokio comparison](../../RE-002-node115-tokio-runtime-drops-link/README.md).
That helper receives no new credit.

The nested futures explain layout and cancellation only. Duration
conversion, companion constant and timer storage are model choices.
No poll identity, LSDA equivalence, full reporter or transport gate.
Next verify which poll branches actually install all three tags and
how the observer parameter reaches the timer.

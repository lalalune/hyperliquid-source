# RE-012 #3911 | How does the observer arm and resume the shared delay?

Network transport caller, shared Foundation helper, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 04ed270143bc9d89380ed2850eb99251f66fcd63. ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: Two identical objects, four complete matches, 32 jump table entries, three offline caller tests. Each layout hits once in 90 trials including swapped sleep and poll slots. Rejected 108 field shifts, 3820 byte mutations and four reversed table pairs.
- Proof of change: [Results](results.json) resolve both [listen-bind](../../RE-012-node115-listen-bind/) 953 versus 955 mismatches and the other two [LU family members](../../RE-001-node115-lu-f64-scaling/). Replay preserves and checks the old body hashes.
- Runtime logs: [Offline checks](offline.log). Only independent Rust with a synthetic timer was executed. No node, network or executor.

## Reproduce

Prepare two locked builds as in [getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
Replay uses rustc 1.95.0 --edition=2024 -O --emit=obj --crate-type=lib
and each Tokio 1.52.3 rlib. From root run

```bash
p=research/work-items/RE-012-node115-tcp-reports/delay-poll
rustc +1.95.0 --edition=2024 --test -O "$p/loops.rs" -o work/test3911
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
work/test3911 --test-threads=1 | sed '$d' >>"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and comparison

[Observer](../observer-delay/) relocation +77 in the same object calls
the delay poll at 0x15d5cb0. The companion at 0x15d5bc7 passes its own
storage after loading 600.0. At 0x15d5cde fresh entry saves seconds at
+8. Either signed zero returns ready without a timer. Unordered takes
the conversion branch. A tiny positive value can round to a zero duration
and still reach construction. The Rust conversion rejects negative values,
NaN and overflow before construction. The timer at +24 spans 112 bytes.
Pending at 0x15d5f47 propagates tag 3 through +136 and +144, then
the caller saves 3 at +160 relative to the observer. On resume both
dispatch tables bypass construction. Ready releases the handle and
timer, records 1 and returns to the observer for immediate rearming.

The inner function returning an async move block changes cold cleanup
layout relative to the 953-byte async function probe. [Rust](loops.rs)
models the call boundaries with external signatures, a Tokio Handle and
opaque timer storage. The test build replaces only runtime operations.
The static replay checks the linked [sleep constructor](../../RE-002-node115-tokio-semaphore-link/)
and [Sleep poll](../../RE-002-node115-tokio-driver-link/) against the complete
409 and 703 bytes behind 0x64e13a0 and 0x64e0858. It verifies the twelve
direct cleanup destinations against earlier compiler images. No dependency
credit requested. Location pointers bind observed LU and core descriptors.
Original source paths and lines differ. Code placement uses only ELF fields,
no masks. Each table is separately relocated from compiler data.

Proposed first-party Foundation registrations in [placed.hex](placed.hex),
decoded byte offsets. Replace the last two extent records in the controller
registry and retain their historical evidence.

| Start | Offset | Raw equal | Placed | Table pair |
|---|---:|---:|---:|---|
| 0x15d5cb0 | 0 | 855 | 955 | 0x4699e8 |
| 0x15ebbe0 | 955 | 855 | 955 | 0x46a000 |
| 0x2a90a50 | 1910 | 853 | 955 | 0x603368 |
| 0x2c7f360 | 2865 | 853 | 955 | 0x60af90 |

No LSDA, panic implementation, scheduler timing, companion preamble,
full listener or transport gate claim. Next compare the separate
inner delay from listen-bind, still 772 versus 784.

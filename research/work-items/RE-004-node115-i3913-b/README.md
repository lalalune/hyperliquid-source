# RE-004 #3913 · FeeTracker binary payload dispatch

Does a MessagePack binary value in the first tracker slot enter the schedule
reader, and can either byte visitor reach its second element?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main bbe2705c14dd7463f0bea77a803a9b3f659015a0. ELF VAs, exclusive ends.
The supplied lalalune #3913 is still applicable. Main reports fees 3/4,
and src/hl-node/src/trades.rs still takes TradeTerms. Its decoder checklist
is stale in part. The byte catalogue has both outer readers, 0x2f8e920
(harness-rematch-03, 41/43 references), and the 0x180e2c0 and 0x47e5be0
variants. No start at 0x2f932a0 was found there. No hosting query was used.

## Replay

From the root with the existing #115 FDE index, Python 3.12.3, Capstone
5.0.7 x86-64 Intel detail mode and rustc +1.95.0 (59807616e), run

```sh
set -e
p=research/work-items/RE-004-node115-i3913-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/i3913-b.log
diff -u "$p/offline.log" work/i3913-b.log
```

The script builds model.rs with rustc +1.95.0 --edition=2021 -Adead_code
in work/ and runs only that independent Rust model. No Cargo dependencies.
Initial make doctor reported no Ghidra. make verify passed signatures and
imports then stopped on the existing tools/elf_index.py packet digest mismatch.
No change to those inputs.

## Observations

offline.log records the direct call bytes, signed PC-relative FDE checks,
sample input hex and both results (consumed bytes, remaining depth, diagnostic).
The entry is 0x3393070 with RDI output, RSI state, EDX zero, uncached
marker byte 1 at state+32 and depth 64 at +34. State+16 and +24 are cursor
and remaining length. The interpreter follows actual relative jump tables
at 0x75bf54 and 0x7560a0. C4/C5/C6 take one, two or four big-endian length
bytes. A short tracker header exhausts input. A short body leaves the bytes
after the header unread (output+8 byte 1, +16 word of 64 bits 0x2500000003).

* Direct binary tracker input commits the whole available declared slice
  before 0x3394488 calls 0x2f932a0 with RSI pointing to start, end, zero
  count at caller RSP+0x690. A nonempty slice advances one byte and calls
  0x36a4ac0. Its unsigned argument and expected struct FeeSchedule reach
  0x3046740. The helper returns 1<<63, taken as failure at 0x2f93353.
* A nonempty tracker fixarray first decrements depth. At 0x3393f24 it calls
  0x337dc30 with the same state and output at RSP+0x500. A binary first
  field now reaches 0x2f8e920 via 0x337ee23 (slice triple at RSP+0x278).
  Its first byte goes to 0x36a54a0, which returns tag 1, tested against
  zero at 0x2f8e9a8. This becomes 1<<63 at schedule output. The tracker
  checks that tag at 0x3393f51 and 0x3395efe and returns the same 32 bytes
  at output+8. Depth stays 63 on this failure. The other schedule xref
  0x3393354 is outside these paths.
* Empty slices call 0x2f7fe90 with index zero. Relative relocations
  at 0x6462980 and 0x6462860 supply tracker and schedule expectations.
  For nonempty slices the vtable methods 0x36cd1f0 and 0x36cd3f0 supply
  struct FeeSchedule and tuple struct FeeRateMapSerde respectively.

## Inference and limits

RE-004-i3913-a-rate-error established scalar rejection alone. This joins
the outer dispatch to that implementation (src/node115-fees/src/rate_error.rs
and rate_map.rs), the foundation unsigned visitor at 0x36a4ac0 and shared
length and formatting helpers. A binary payload beginning C4 supplies the
integer 196. It does not start another object. Both first-element helpers
unconditionally construct errors, so later byte elements are unreachable
on these paths. This says nothing about ordinary sequence success.

1,557 Rust comparisons cover all byte values for each width at both levels,
empty and longer slices, trailing data and direct truncation. In-memory
instruction mutations change the bin16 rotation and duplicate the low
payload half. Both are detected. No target code runs. The bounded interpreter
stops at 0x3046740, reconstructs diagnostic text from arguments and templates
and supplies a distinct 32-byte test pattern to check propagation. Actual
formatted bytes, allocation, cached markers, map dispatch and other reader
variants remain unchecked. Next trace successful schedule arrays and map
field dispatch. No normalization, compiled body match, candidate window,
registry or gate credit.

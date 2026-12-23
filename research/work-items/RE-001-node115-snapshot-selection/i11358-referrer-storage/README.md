# RE-001 #11358 · Which row count controls referrer storage?

Node runtime / fees / foundation. Static observations on Linux x86-64 #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 32b94d0d02da9c411d6c307d82ece9cf8b05da22.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-cli stops at the producer edge and
i11358-referrer-row-keys describes the consumers. The new trace follows
the intervening constructor. ELF VAs, exclusive ends, text offset VA
minus 4096. The R13 output from 0x231ef30 becomes RSI at 0x273bbe8.
RBP supplies the output and is then saved as the writer's referent.

* 0x2daff70 reads pointer at +8 and count at +16. Below two it skips
  sorting. For 2 through 20 it calls the registered insertion sort
  node115-coll-w12-26cf880 with prefix length one. For 21 and above
  slot 0x64e8650 selects 0x4f408e0. All three join at 0x2daff99.
* After 0x23180c0 the caller reloads all three fields. For retained
  length at most 64 the temporary holds capacity, pointer, zero head
  and length. node115-btl-24d2b00 (VecDeque shrink_to) receives minimum
  zero. Both 16-byte halves are copied out after it returns.
* Above 64 the iterator words are base, base, capacity, base+80*length.
  0x23b5a10 receives output+8, calls node115-coll-w12-22c9290 and
  checks the resulting length again. Its >=21 arm uses slot 0x64e5878.
  The nonempty success path initializes a 0x350-byte node, calls the
  B-tree bulk operation 0x1cde9f0 and returns two words plus count.
  Only after normal return does the outer constructor set output[0]
  to 2^63. This explains the consumer's two layouts.

## Implementation and comparison

Static branch replay supplies both counts, assumes valid vector bounds
and normal returns, and does not simulate callees. Eight cases include
65 -> 64 and 65 -> 65. All three one-step threshold corruptions fail.
Two complete 323-byte target FDEs at 0x4f408e0 and 0x4f39c10 match
293/323 raw and 279/279 outside eleven four-byte call displacements.
Ten resolved destinations agree including cleanup. Offset +0xbe calls
0x4f9c660 versus 0x4fa0780. Both have 1857-byte FDEs. Their semantics
remain open. RELATIVE slots use the pinned .rela.dyn slice. No Rust
build, linked-source credit, unwind proof or gate requested. Controller
can annotate the three existing helper windows with the caller edges.

## Reproduce

Test results: Python 3.12.3 and Capstone 5.0.7 Intel at repository root.
Runtime logs: trace.txt contains FDE headers, body hashes, raw instruction
slices, controls and comparison offsets. No captured execution.

```sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-storage
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
```

Next resolve which adjacent keys 0x23180c0 collapses and which value
reaches the storage test. State restoration and block replay remain open.

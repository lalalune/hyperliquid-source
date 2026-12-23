# RE-001 #18085 — What follows the iterator return?

Foundation and action-wire, Linux x86-64 #115 static ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ec673e4bfb98d91980477a464e572c6858b6c0a6. Only iterator-drop changes.

## Reproduce

Python 3.12.3 with assertions and Capstone 5.0.7, from repository root.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit/iterator-drop
PYTHONPATH=tools python3 "$d/check.py" | diff -u "$d/raw.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_catalogue_inventory_packets
```

## Evidence

The map-drop replay establishes both incoming edges per iterator.
A hypothetical 110-byte prefix through ret misses 94 bytes in each
204-byte FDE, including both landing pads for the ordinary loop.
The full registered windows already include those bytes.

| Iterator | Field call +47, +60, +117 | Remaining pair call +156 |
|---|---|---|
| 0x2823920 | 0x2780900 | 0x27757b0 |
| 0x3d62070 | 0x3d59540 | 0x3d54190 |

The count is the unsigned difference between pointers at +24 and +8
shifted right six. A zero count takes the borrow branch before any
field call. Each iteration handles offsets 0 and 32 and advances 64.
The LSDA directs first-field failure to +110 to process offset 32.
Second-field failure enters +130 and skips that retry. Both advance
the saved base by 64 and decrement the saved pre-subtraction count.
One pair at failure therefore leaves zero further calls. Later pairs
go through +156 once each. Secondary failures at +117 and +156 select
+124 and +198 respectively, both through slot 0x64df4c0.

Both exits skip the buffer transfer for zero capacity. Otherwise
they pass the base pointer, capacity shifted left six and zero in EDX
through 0x64df4a0, a tail jump normally and a call before resume on
unwind. Field, pair and capacity are layout inferences for valid inputs.

## Implementation and comparison

Replayed RE-002-node115-thinlto-external-slots-link Rust 1.95.0
linked-code.bin at offsets 649036 and 716257. Both match 188/204
raw and 188/188 outside four rel32 operands at 48, 61, 118 and 157.
Redirecting the last to the single-field entry still qualifies twice.
Six flips across the count shift, unwind stride and loop exit fail.
raw.log contains complete disassembly, hashes, comparisons and LSDA rows.

## Results and limitations

Both replays and 12 inventory tests passed. No fresh compilation,
source relocation identity, runtime claim, registration or gate change.
Next check whether the remaining-pair callee preserves the two offsets
and the same field destinations when the first call fails.

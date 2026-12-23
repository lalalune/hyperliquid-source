# RE-010 #3914 · Ledger vector growth failure routes

Linux x86-64 l1-shared, node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d5b2c5e2eee6de38006f6f5800709bf22f2422a4.

## Reproduce

From repository root with Python 3.12, pyelftools, GNU binutils 2.42
and rustc 1.95.0. Reuses record-growth build flags and linked Rust
append. No external Rust dependencies. Only synthetic appends execute.
No deliberate allocation failure or captured code execution.

```sh
set -e
d=research/work-items/RE-005-node115-event-context-id/record-growth-errors
for i in 3 4; do
  bash "$d/replay.sh" "work/i3914/growerr$i" > "/tmp/3914err$i"
  cmp "$d/offline.log" "/tmp/3914err$i"
done
```

## Evidence

The earlier comparison stopped at the 0x5962ade call. The [log](offline.log)
includes ELF VAs, complete FDE-to-symbol comparisons, raw bytes and resolved
RELATIVE slots. At 0x5963664 the 248-byte layout goes through unsigned
multiplication and the combined overflow and size test against 2^63 minus
alignment 8. For a full valid ledger vector, doubling capacity 18595508138820112
still fits that bound. One more element of old capacity fails it. These
are arithmetic boundaries, independent of available memory.

On rejection 0x596368f clears R14 and the common store places zero at
result +8. A null allocation at 0x5963707 instead stores alignment at +8
and size at +16. Both have tag one. The grow_one error block loads these
slots and 0x141e264 tests the first. Zero reaches capacity_overflow at
0x141e280. Only 17 literal bytes belong to the message (encoded argument
0x23), followed by unrelated data. Location resolves to raw_vec/mod.rs
line 28 column 5. Nonzero reaches 0x141e251 then 0x5c827a0, swapping
arguments twice. The path through 0x5c9af00 and 0x5c78370 reaches
0x5c81140, selecting a hook via BSS or the default before abort on return.

## Implementation and comparison

Two identical logs including replay of the preceding append check.
Seven full Rust dependency bodies, 129/167 raw equal, 119/119 outside
12 four-byte RIP-relative or call displacements listed in the log.
113 equal data bytes (17 message, 16 location scalar fields, 80 path).
Eleven redirected slots rejected, each data span distinguished from a
last-byte mutation. Six capacity cases checked. No new source or window
registration and no acceptance gate requested.

## Results and limitations

The dynamic hook value is unknown. The differing finish_grow extent,
default hook body, panic and abort internals and final ELF remain open.
Next resolve the normal alignment-8 allocation and reallocation edges
at 0x5963701 and 0x59636cb for this record layout.

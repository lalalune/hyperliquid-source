# RE-007 #3916 compiled filtered cursor transitions

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 10e0623c5c1d333c3d5c32ef469b991d1e61942f. Does the inline Rust
candidate preserve both the emitted rows and the whole 288-byte state?

## Reproduce

From root on Linux x86-64, rustc 1.95.0, GNU objdump 2.42, Python 3.12.3,
Capstone 5.0.7. Fresh output directories. Static interpretation only.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/cursor-lockstep
bash "$q/replay.sh" work/trace1 | diff - "$q/results.txt"
bash "$q/replay.sh" work/trace2 | diff - "$q/results.txt"
```

## Evidence

Change types: non-ui

Proof of change: Previously only the call sequence of the 1,121-byte
ThinLTO variant had been compared. Replay first reproduces the sibling
inline-walk packet including raw code, relocations and FDEs. The static
decoder reads either the original 1,113-byte body at ELF VA 0x5acec10
or 0x5acf070, or the independently built Rust section placed at that
VA. These are separate reads with fresh memory. Both use the same
verified tree bodies at 0x5139a50 and 0x51356d0. No ELF modification.

Test results: Per target, 832 streams, 11,104 polls including double
exhaustion, 2,704 ring installations. All result tags and live payloads
(20 address bytes and u64 key) agree. 3,600 raw state mismatches per
target, all confined to byte +144 with active tag 2 or 3. All other
287 bytes agree on every poll. No normalization of tree state. Moving
the candidate tree or ring selection load back eight bytes breaks mask
zero at poll 6 or 0 respectively on both variants.

Runtime logs: results.txt includes the first unequal state pair, the
first 64 stream comparisons per VA and combined hashes of all trace
pairs. Each trace hashes successive one-byte payload lengths, payloads
and raw states. The low six bits select alternating child layout, tree
outer, unmatched outer selection, absent active, absent supplement and
absent outer. Remaining bits vary nonempty ring length from 13 down to
one. Outer rows start with an empty tree and empty ring. Thirteen-key
trees include an internal hit. Addresses vary across all 20 bytes.

## Interpretation and limits

At 0x5acee83 through 0x5acee97 the target computes the second slice
length in r8. The store at 0x5acec9b (4d898690000000) persists it.
For capacity 15, head h and length n, all 195 pairs confirm
max(0,h+n-15). The candidate store at +0x6b uses n for wrapped rings
and h+n otherwise. Both store zero for the empty ring fixture.
Mask zero poll one exposes 2 versus 13. The interpreter checks every
observed memory read overlapping this word and only permits tree tags
0 or 1. Its use for a remaining tree count explains why a difference
can survive ring iteration without affecting this stream.

This is a counterexample to complete state identity. Shared interpreter
and helper assumptions remain, as do upstream reachability and behavior
outside these inputs. No new registration or gate. Next test whether
the caller copies or observes the inactive word across collection.

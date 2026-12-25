# RE-006 #3915 · Caller state during TWAP predecessor removal

Orderbook, Linux x86-64 node #115. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Analysis at 094b568c5bef2108e9023ec4404817bcd19fcde1. MIT.

## Evidence

The account-root and live-tree comparisons left tracking unwind
records open. Following their actual Rust caller relocations gives
these ELF VAs. Both leaf calls in each row reach the same function.

| Caller | Call offset | Tracking | Leaf |
|---|---|---|---|
| 0x51f4fe0 | 0x1f | 0x4d37400 | 0x4d25fe0 |
| 0x51f50f0 | 0x1f | 0x4d32190 | 0x4d17e10 |
| 0x51d8f30 | 0x10b | 0x4d32f50 | 0x4d21e20 |
| 0x51d8a70 | 0x10b | 0x4d345e0 | 0x4d2a110 |

At +0x19 the zero-height branch goes to +0x252. There the direct
leaf path passes the caller result pointer saved in rbx and a
handle at rsp+80. The call is at +0x26d. The predecessor path
at +0xfe loads a u16 at node +0x246, subtracts one and stores it
as the slot at rsp+120. Its +0x123 call passes a temporary result
at rsp and a handle at rsp+104. Both handles have zero height.

## Implementation and comparison

All four 48-byte FDEs agree after placing their CIE distance and
PC-relative start. The shared 24-byte CIE matches raw. No LSDA.
The prologue 534881ecc0000000 saves rbx and reserves 192 bytes.
The decoded canonical frame address at both calls is rsp+208,
with return PC at CFA-8 and saved rbx at CFA-16. The first
epilogue reduces the offset to 16 then 8 at +0x27c and +0x27d.
It returns to 208 at +0x27e for the remaining code and falls to
16 then 8 again at +0x30d and +0x30e. Flipping bit 3 of FDE
byte 22 changes the offset at +8 to 216 in each record.

Two builds repeat 3100/3132 raw, 3132/3132 placed, no masks.
All eight PLT32 fields use leaf VA minus field VA minus four.
Each byte flip and destination shift by eight breaks comparison.
comparison.json preserves full code, FDEs, states, edges and deltas.
These are existing coll-w12 dependency ranges. No duplicate
registration or gate requested. Six host tests passed, including
each victim in 12, 33 and 96 sequential account insertions, with
distinct order IDs, survivor payloads and repeat misses. This
does not measure branch coverage, runtime unwind behavior or
whole-program identity. Next trace predecessor replacement after
+0x128 into the returned cursor and the internal separator slot.

## Reproduce

Run from repository root with Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7 and rustc 1.95.0. The pinned parent secondary.rs and
priority-range mymap.rs build with the same four-unit ThinLTO flags
as live-tree, preserved in comparison.json. Add --write to regenerate.
Only the host fixture runs. No captured execution, network or Cargo.

~~~sh
set -eo pipefail
d=research/work-items/RE-006-i3915-twap-secondary; export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout:$d/account-tree:$d/account-ring:$d/account-root:$d/account-leaf:$d/account-balance:$d/account-cleanup:$d/cursor-panic:$d/live-tree
u=$d/tracking-frames
python3 -Bu "$u/frames.py"
t=$(mktemp -d work/track3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$d/secondary.rs" "$u/median.rs" > "$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$u" && sha256sum -c MANIFEST.sha256)
~~~

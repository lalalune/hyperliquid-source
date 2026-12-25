# RE-005 #3912 · Inline retracement close before activationPx

Action-wire, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference e8b94e1fe98af09250912967eec52ea37a9a4819.
ELF VAs, decimal offsets from the 0x46d4190 writer FDE ending at
0x46d4bfb, reached at 0x36b1558. Static only.

## Evidence

pct-value stopped after setting has_value. The inline end then reads
depth at serializer +24. Zero branches at +1287 to +2654, loading
0x6493848 and calling through 0x64df848 to 0x1681e40 before any
decrement or LF. The source panic location differs in path hash and
line (2048 vs 2032, both column 9). Zero is a boundary control, with
no claim of reachability from an ordinary opening sequence.

On positive depth +1300 commits depth minus one before checking LF
capacity. The +2455 and +2491 blocks request one byte from 0x43bd910
for LF and brace respectively and reload length. The intervening
indent loop can independently grow by the width and replace r14
with memcpy. Both brace paths converge at +1441. The saves at +944
and +978 supply payload and serializer through stack offsets 24 and
16. The reloads restore r13 and r14 before the brace at +1455 and
the has_value store at +1467. The latter uses r14 even when rbp
now holds the indent pointer.

## Reproduce

From root, use the parent driver.rs, locked offline build and ThinLTO
profile as in ../asset-decimal. This run reused both output directories.
Rust 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$d/build.sh" work/i3912repeat
PYTHONPATH=work/esc-libs python3 -B "$d/retracement-close/replay.py" work/i3912fresh work/i3912repeat | diff -u "$d/retracement-close/offline.log" -
```

## Implementation and comparison

Both Rust objects, relocations and links agree between builds. Raw
target matches for [1280,1358), [1360,1472), [2455,2527), [2654,2667)
are 70/78, 107/112, 62/72 and 5/13 with Rust offsets shifted by
-3, 0, +3, +3 respectively. No masks. The alignment nop (2 vs 5
bytes) is interpreted but excluded from these counts. offline.log
preserves bytes, reference bindings, differences and 28 rejected
bit flips including four reference field integrity controls.

The static replay visits 70/70 selected instructions across 240 cases
per image. Initial length 17, depths 0 through 4, widths 0/1/3, spare
0 through 7 and reserve slack 0/2 exercise moving buffers and volatile
register loss. Assumes valid disjoint storage, unchanged saved slots,
returning reserve and memcpy contracts. No allocator, panic execution,
unwind, full writer identity or gate claim. Next check the activationPx
key return branch and two-byte separator growth before the Option test.

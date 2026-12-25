# RE-005 #3912 · Preserving the sz slice through quote growth

Action-wire, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source 90d60a5ecb16aa9b109868b558130b59dd0dd080.
Static ELF VAs. Caller 0x36b1558 enters [0x46d4190,0x46d4bfb).
Offsets are decimal from the writer start.

## Evidence

The separator replay ended at +504. The earlier escape comparison
bound +546 but left its argument preservation and return unchecked.
[504,583) and [1891,1972) connect these sites to the reduceOnly load.

The sz pointer and byte length come from payload +40 and +48. At
capacity equality +522 goes to +1891. The writer saves length in
r15 and pointer in r12 across +1919, which passes the Vec, old
length, 1, 1, 1 to 0x43bd910. It restores rdx and rsi and reloads
length before the opening quote. +546 passes Vec and the original
slice to 0x46708b0. After return it tests the updated Vec length
against capacity. Equality reaches +1939 and the same reserve via
+1958. Both joins read the current data pointer. Each quote is
committed separately and serializer +32 becomes 1 after the second.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0 (59807616e). Reused both ordinary builds of the parent
driver.rs. Recreate using the locked offline ThinLTO profile.

```sh
p=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$p/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$p/build.sh" work/i3912repeat
export PYTHONPATH=work/esc-libs
for t in escape-bindings boolean-values sz-quotes; do
  python3 -B "$p/$t/replay.py" work/i3912fresh work/i3912repeat | diff -u "$p/$t/offline.log" -
done
```

## Implementation and comparison

Objects, links and relocation lists agree across builds. 149/160
raw bytes match, 160/160 after evaluating three PLT32 fields at
observed destinations minus field VA minus four. No masks. All
1280 individual bit edits per image fail placement equality.
offline.log retains bytes, tables, call targets, hashes and counts.

The static model drops volatile arguments, moves buffers on growth
and uses the bound escape tables for plain runs and escapes. Python
JSON with ensure_ascii=False supplies the independent output oracle.
Cases include each ASCII character, all controls together, empty,
decimal text, quote/backslash/slash and multibyte UTF-8. Spare spans
zero through output length plus one, modeled growth slack 0 or 2.
Both images cover 39/39 instructions and 1988 cases each. Neither
quote grows in 994, only opening in 126, only closing in 728 and
both in 140. These counts depend on the growth model.

Assumes valid disjoint storage, successful reserve and returning
escape helper. No allocator execution, failure-path equivalence,
new registration or full gate. Next isolate the capacity comparison
and spill scheduling at +1080 inside the pct key path.

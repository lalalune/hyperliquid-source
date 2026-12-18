# RE-001 #3906 · Which pointer does the 160-byte row reader pass to cleanup?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e3a5aed7f52e31405c15fd34a23f2b8d666f4dcc. Static comparison only.
Both readers remain open. The vector helper is a control outside the lane.
No registrations or gate changes.

## Evidence

Inside the FDE starting at ELF VA `0x322d850`, direct calls at `0x322da33`
and `0x322dd48` enter `[0x379f730,0x379fb9e)` and
`[0x378e040,0x378e4c3)` respectively. Both use 160-byte rows, limit the
allocation hint to 0x1999 rows and call `0x3cba660` after collecting rows.
The relevant calls in the first reader are at `0x379fac0` and `0x379fb4f`
to `0x3d95770`, at `0x379fb2c` to `0x36dc730`, and at `0x379fb8b`
to `0x36cee50`. The latter also calls `0x3d95770` in a loop with stride
0xa0. The two 219-byte destructors load capacities at +32 and +56 versus
+0 and +24. Their nested store loads are at +80 versus +48. The shifted
loads explain why the first two call sites can pass a pair pointer and
the third can pass a value pointer. The log binds the extents, first
instructions, direct caller bytes, raw hashes and relocation fields.

## Implementation and comparison

`rows.rs` models a 32-byte key and a 128-byte value. Two owned strings,
a map with 40-byte entries and a six-word tail are layout hypotheses.
The widths do not identify the named fields, the string encodings, the
nested key order or the original deserializer. The experiment uses the
repository's P06 L1Map implementation and a derived Serde decoder.
The shared build also reads a map with a u64 key and the same value.
The single build removes only that call. Both keep the same three drop
users and compiler settings. The inlining thresholds were selected
experimentally and are not a finding about the node build.

| Complete FDE | Target bytes | Shared build | Single build |
| --- | ---: | --- | --- |
| 0x379f730 | 1,134 | 1,052 raw equal, 1,049/1,058 outside 19 fields | 1,150 bytes |
| 0x378e040 | 1,155 | 1,171 bytes | 1,171 bytes |
| 0x36cee50 | 195 | 164 raw equal, 162/171 outside six fields | 173 raw equal, 171/171 outside six fields |

In the shared reader the first difference at `0x379faa5` is an extra
`add rdi,0x20` before the loop and a shorter alignment NOP. All three
object calls resolve to value drop glue. The target uses two distinct
destinations with different pointer bases. The nine differing bytes
are outside the relocation fields and cannot be masked. The single
build reproduces the vector destructor loop with calls to pair drop
glue but loses the matching reader extent. No result combines bytes or
calls from the two variants.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33 and GNU binutils 2.42. The build uses
vendored sources, the P06 Cargo.lock, ThinLTO, opt-level 3, overflow
checks and the three LLVM inlining options in build.sh. The final
linker is disabled. Each output name must be fresh.

```sh
d=research/work-items/RE-001-map-cleanup-379f730
bash "$d/build.sh" i13check1
bash "$d/build.sh" i13check2
python3 -B "$d/compare.py" work/i13check1 work/i13check2 | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
for va in 379f730:379fb9e 378e040:378e4c3 36cee50:36cef13 36dc730:36dc80b 3d95770:3d9584b; do
    objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
```

The replay requires identical selected bodies and relocation roles across
the two runs. Only the four bytes of each object PC32, PLT32 or GOTPCREL
field are excluded. A GOT address is a slot, not a resolved callee.
Shortening, extending and flipping each unmasked byte of the positive
control separately must fail. No aligned metrics apply to unequal lengths.
The helper bodies, indirect targets, data contents, unwind information,
vtables, linked placement and behavior are not closed. Next test whether
separate compilation of the pair and value destructors preserves both
pointer bases in the same reader.

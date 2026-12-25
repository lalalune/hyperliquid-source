# RE-005 #3912 · trailingStop boolean payloads and exact-fit growth

Action-wire, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source acfbcad1c2be4fd8e89034cbe6b57f96a8541a33.
Static ELF VA 0x36b1558 calls writer FDE [0x46d4190,0x46d4bfb).
All ranges below are decimal offsets in that FDE.

## Evidence

The previous separator comparison stopped at +334 and +664. The
loads [253,258) and [583,588) select payload +84 and +85 into ebp.
The key paths preserve rbp under SysV. [334,428) and [664,758)
test bpl against 1. Odd selects a four-byte true immediate, even
stores the final e before the first four bytes of false. Unsigned
remaining space at most 3 or 4 respectively enters [2071,2137)
or [2137,2203) by field. Each pair calls 0x43bd910 with Vec, len,
literal width, 1, 1 and reloads len before rejoining the buffer
load. Both paths commit len before serializer +32 = 1.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0 (59807616e). Reused ordinary outputs of the parent
locked offline ThinLTO profile. To recreate in fresh directories run

```sh
p=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$p/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$p/build.sh" work/i3912repeat
for f in work/i3912fresh work/i3912repeat; do cmp "$p/driver.rs" "$f/ordinary/driver.rs"; done
export PYTHONPATH=work/esc-libs
for t in field-separators retracement-close boolean-values; do
  python3 -B "$p/$t/replay.py" work/i3912fresh work/i3912repeat | diff -u "$p/$t/offline.log" -
done
```

## Implementation and comparison

Both builds of driver.rs agree on object, link and relocations.
314/330 raw bytes match. Evaluating four PLT32 relocations against
each image's observed reserve destination gives 330/330, no masks.
All 2640 single-bit mutations per image fail. offline.log includes
raw bytes, FDE hashes, differing offsets and resolved references.

Static path evaluation uses the decoded mask, limits, stores and
increments for 256 inputs times 7 spare capacities per field per
image. 1152/1792 require reserve. Assumes valid Vec and returning
growth preserving length and prefix. High bytes test the emitted
predicate only. No claim about accepted input, helper identity,
whole writer identity, registration or gate. Next follow sz through
both quote reserves and the escape call.

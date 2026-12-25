# RE-004 #3908 Assets · tier sort paths and duplicate order

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base bba91c66ecfeb1b2a829b5ec8fe575998a6c74ff. ELF VAs below.

## Reproduce

From repo root with GNU readelf, Python and the rustc 1.95.0 locked offline
consumer build from large-tier-map (versions in result.log), run

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/tier-duplicate-order
bash "$q/build.sh" >work/order.log
cmp "$q/result.log" work/order.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The previous packet stopped at one wrapper. The conversion at 0x3cc5bd0
and constructor at 0x387b360 have different insertion symbols. In each
ThinLTO build both definitions have offset zero and size 191 in the same
section 3. Count 0x4370370 once. At 0x43703ca the unsigned comparison and
JAE skip shifting equal keys. The two longer sorts use different wrappers,
drift bodies and quicksort slots. The symbols follow actual caller RELA
records. Target callee addresses come from calls and dynamic relocations.

At 0x3cc5bfe the conversion calls 0x3d9a120. The first equal pair exchanges
32 bytes after the key at 0x3d9a15f. Later equal keys exchange four qwords
at 0x3d9a1cd with the previous retained value. Unequal keys copy 40 bytes
at 0x3d9a190 and increment the retained count. The store at 0x3d9a214
precedes the caller reload at 0x3cc5c0a and comparison against 64.
Thus the last **sorted** payload wins. Last input wins assuming stability
on the deeper sort path. The one-row initializer cannot demonstrate this.

## Implementation and comparison

The unchanged MIT storage implementation runs in a separate Rust test copy.
order.rs checks all fields and unsigned key order against independent
last-pass expectations in 33 cases, including 256 rows shrinking to 64,
260 to 65 and empty input. Both builds agree on all eight complete FDEs.
result.log preserves target and object bytes, disassembly, field offsets
and placed bytes. Raw 4905/5074, two raw bodies and six placement-only.
All 44 PLT32/GOTPCREL fields use S+A-P with A=-4 and target layout,
no masks. All 5074 byte flips and 44 shifted operands fail equality.

## Results and limitations

Controller candidates after dependency deduplication are the additional
wrapper 0x36eac80 (232/263 raw) and 0x3e08630 and 0x3e3c720 (each
1686/1710 raw). All three match after placement. No gate requested.
The remaining five are context or prior comparisons. No captured execution.
External memcpy ends at its import slot. Quicksort bodies, allocator,
unwind data, initializer mismatch and global placement remain open.
Next compare the constructor's bulk_push and its panic data.

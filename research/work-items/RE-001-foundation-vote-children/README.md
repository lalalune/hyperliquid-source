# RE-001 · #3906 · Three short vote drops

Foundation research allocation, rust-core dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 450df4700d, including action types from f4f05072e6. Static only. Can the [vote map probe](../RE-001-node115-alt-vote-maps/)
explain the drops called by both BTreeMap dedup iterators and the first map
destroyed in the global vote key's oracle-change arm?

## Evidence

These are distinct complete .text FDEs, below the probe discovery threshold
of 150 bytes. ELF VAs map to file offsets by subtracting 0x1000. See
[census.json](census.json) for exact FDE/CIE and LSDA locations, source and
target hashes, compiler symbols, relocation fields and raw differences.

| FDE, exclusive end | Direct call | Model | Raw | Outside relocations |
| --- | --- | --- | ---: | ---: |
| 0x1c56860..0x1c568b3 | 0x1c5adb3 | nested Option of validator vote row | 69/83 | 63/63 |
| 0x1c58bf0..0x1c58c46 | 0x1c5c575 | nested Option of global vote row | 68/86 | 66/66 |
| 0x24b0830..0x24b087f | 0x24b49bf | map of oracle changes | 68/79 | 67/67 |

The [caller comparisons](../RE-001-node115-alt-vote-maps/records.json)
at 0x1c5ad50 and 0x1c5c510 identify DedupSortedIter drops. At 0x1c56860,
a signed comparison of the word at +176 skips both drops for the lowest
two signed values. Otherwise it drops the key via 0x1c5f5f0 and then the
value at +176 via 0x1c5e710. At 0x1c58bf0 the low dword with bit zero
cleared is compared with 134. Values 134 and 135 skip both calls. Other
values reach 0x1c5df90, then 0x1c55430 on the field at +240. Each exceptional
path calls the same value drop, then _Unwind_Resume via 0x63f0a50. A second
throw reaches 0x64df4c0, resolving to 0x1680cab.

The [global key](../RE-001-foundation-vote-row/) dispatches through
0x5ee708. Entry 89 goes to 0x24b4995. The call at 0x24b49bf passes
key +56 to 0x24b0830. Negating the first word branches on overflow for
the high-bit-only sentinel, selecting the tree drop at 0x247ec90 with +8.
Otherwise 0x24fccd0 runs first, and nonzero capacity gives the sized
deallocation at GOT slot 0x64df4a0 (RELATIVE to 0x635de30).
The shift by three followed by a multiply by nine implies a 72-byte row.
The interpretation as a PerpCoin and oracle change follows from the
compiled drop, stride and dispatch context. The key destructor itself
remains unmatched. The 779-byte vote-map build and the 793-byte target
share the same 30 groups of labels but differ in optional field tests
and constant materialization. No key bytes receive credit here.

## Reproduce

From the repository root, with two fresh output directories, Rust 1.95.0,
Linux x86-64, Python and pyelftools. The existing probe's Cargo.lock, local
patches, ThinLTO, overflow checks and jemalloc are unchanged. No captured
code or probe executable runs.

```sh
d=research/work-items/RE-001-foundation-vote-children
p=research/work-items/RE-001-node115-alt-vote-maps
for dir in work/j7 work/j7b; do
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/$dir" RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps' cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --release --locked --offline --bins
done
python3 -B "$d/census.py" work/j7 work/j7b
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Both rebuilds after f4f05072e6 used one job. The six LLVM symbol suffixes changed, with identical body bytes and destinations. Append
`--write` to regenerate the two evidence files, if needed.

## Results and limitations

[Offline comparison](offline.log) and [compiler bodies](bodies.bin).
The two builds agree on the three extracted bodies, relocation tuples,
FDE instruction bytes and exception tables. All three are relocation-qualified,
zero are raw-equal and zero unmatched, 205/248 raw and 196/196 outside
13 four-byte PLT32 or GOTPCREL operands with addend -4. Each operand
is separately resolved and pinned. Both length changes per window and
1,984 individual bit flips fail. FDE instruction bytes agree exactly,
as do the two 28-byte LSDAs. The third has none. CIE, personality, frame
addresses, linked placement, full data and helper identity remain open.
No vtable transfer is observed here.

These are layout models. The 64-byte and 128-byte values in the existing
probe are stand-ins. These outer drops only establish offsets and call
patterns. They cannot establish the payload fields or source names.
No twin credit or gate change. Next compare the 342-byte value drop at
0x1c5e710 against the inferred 128-byte layout.

## Existing coverage

While this comparison was pending, d357703d07 registered all three
starts in [batch 04](../../byte-windows/harness-rematch-04.json).
All three compiled body hashes agree. This packet adds direct caller
and dispatch checks, destination validation, exception metadata and
corruption controls. It contributes zero additional registered bytes.

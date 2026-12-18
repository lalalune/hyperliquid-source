# RE-001 #3906 · Which key orderings survive a check of the called sort?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparisons against the source tree at 7c9167a62f. No gate change.

## Evidence

These are three distinct complete .text FDEs, in ELF virtual addresses.
[census.json](census.json) gives five direct E8 call sites per constructor,
full body hashes, exception metadata and every relocation offset, kind,
addend, role, target destination and resolved GOT binding where applicable.

| Constructor range | Row bytes | Raw equal | Equal outside fields | Short sort |
|---|---:|---:|---:|---|
| [0x3cb2780,0x3cb293c) | 64 | 418/444 | 416/416 | 0x43733a0 |
| [0x3cb9cd0,0x3cb9eb7) | 32 | 440/487 | 435/435 | 0x4370b40 |
| [0x3cbbb20,0x3cbbd02) | 104 | 439/482 | 434/434 | 0x43752e0 |

At 0x3cb27c9 the equality scan loads both halves of a 32-byte key.
The call at 0x3cb28e5 disambiguates the order. At 0x4373411 a subtraction
begins on the first word, followed by SBB at +0x78, +0x83 and +0x8e
relative to the sort entry. SETB records the final borrow and OR combines
the four differences. The backward scan repeats this at +0xfc. The Rust
model compares unsigned four-limb integers with the low word first in
memory. All 323 bytes of the called sort agree raw. Deriving array order
on four u64s gives identical constructor bytes and relocation roles but
a 364-byte sort. In particular [MAX,0,0,0] precedes [0,1,0,0] in the
reconstructed order. This reverses the result for arrays.

At 0x3cb9da3 the duplicate scan subtracts 8 from a byte and substitutes
15 on borrow. Equal rank 15 triggers a comparison of the original bytes
at 0x3cb9dc9. The sort at 0x4370b40 does the same at +0x6c and +0x7b
and uses unsigned byte order at +0x95. A Rust enum with 15 unit variants
followed by one variant holding an eight-way enum reproduces all 440
sort bytes. In this model encoded 8 through 22 precede 0 through 7.
The domain and variant names are inferred. No behavior is claimed for
other encodings.

At 0x3cbbb70 the scan compares 20 bytes at row offset 8, then compares
the qword at offset 0. The call at 0x3cbbc98 reaches 0x43752e0, whose
476 bytes match outside a single four-byte GOTPCREL operand for memcmp
via 0x64dfb50. The sort uses unsigned qword order on equal byte arrays.
The [related constructor](../RE-001-map-ordered-key-3cb83a0/README.md)
at 0x3cba470 passes a masked byte check but its first call reaches
0x3da77d0. Here the first call reaches 0x3da3970 and the load at
0x3da3a0b tests a nested map at offset 32 in a 104-byte row. The
deallocation at +0xc3 uses capacity times 96. The two constructor
addresses have different call bindings. Only 0x3cbbb20 is counted here.

## Implementation and comparison

[build.sh](build.sh) reuses the locked RE-002 SmallMap probe with
array_windows for adjacent pairs and the previously tested composite
key. [value.rs](value.rs) supplies the other two key models.
[models.rs](models.rs) checks sizes and the nested map offset.
These are stand-ins for layout, comparison and drop, including synthetic
Deserialize implementations. The original domain types and JSON schema
are unknown. The short sort covers lengths 2 through 20. At 21 the
constructor selects driftsort. Unique rows switch to a tree above 64.

Two independent rustc 1.95.0 builds with opt-level 3, ThinLTO, 16 codegen
units and overflow checks give the same [object bytes](bodies.bin) and
records. Three relocation-qualified constructors, zero raw-equal
constructors, 1297/1413 raw bytes and 1285/1285 outside 32 four-byte
PLT32/GOTPCREL operands. Every unmasked byte is separately flipped,
each destination shifted and each extent shortened and extended by one.
All mutations fail. The FDE comparison excludes the CIE delta, PC and
LSDA pointer. CFI and the 28, 56 and 52 LSDA bytes agree respectively.

Short sorts are uncredited edge checks. Vec::drop at 0x3da3f60 and
0x3da3970 remains unmatched at 116 vs 276 and 196 vs 308 bytes
respectively. [census.py](census.py) follows the constructor symbols
and retains both hashes for each mismatch. Other drops, tree creation,
deque shrinking, long sorts, allocator internals, CIE/personality,
callee unwind metadata and ELF placement remain open. No vtable or
literal reference occurs in these constructors. Next compare how
BTreeMap::drop is inlined into the tagged and nested vector drops.

## Reproduce

From the repository root on Linux x86-64 with fresh output directories.
Only the synthetic tests execute. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-map-key-order-3cb2780
mkdir -p work
bash "$p/build.sh" i9h
bash "$p/build.sh" i9i
python3 -B "$p/census.py" work/i9h work/i9i
cargo +1.95.0 test --offline --locked -j3 --manifest-path work/i9h/model/Cargo.toml -p pairs --target-dir work/i9tests
for bounds in 3cb2780:3cb293c 3cb9cd0:3cb9eb7 3cbbb20:3cbbd02 43733a0:43734e3 4370b40:4370cf8 43752e0:43754bc 3da3970:3da3aa4; do
    objdump -d -Mintel --start-address="0x${bounds%:*}" --stop-address="0x${bounds#*:}" artifacts/node/115/hl-node
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append --write to the census command to regenerate its outputs.
To register on the preceding tree, stage the packet, run
`python3 -B "$p/register.py"` and regenerate with `make catalogue`.

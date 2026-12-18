# RE-001 #3906 · Precompile row promotion at 0x3881700

Foundation, rust-alloc dependency. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 193c75eeaf. Does the key and value model associated with the
bulk loader reproduce this caller's conversion from a ring to a tree?

## Reproduce

From the repository root with fresh ignored output directories.
[build.sh](build.sh) uses the checked-in bytes 1.11.1 source, the
existing jemalloc declaration module and the rustc 1.95.0 Linux
x86-64 sysroot. It builds an optimized rlib with overflow checks,
v0 symbols and embedded bitcode. A ThinLTO driver retains the function
address. The linker is true. No captured or generated application runs.
[offline.log](offline.log) includes compiler versions and input hashes.

```sh
p=research/work-items/RE-001-precompile-promote-3881700
(cd "$p" && sha256sum -c MANIFEST.sha256)
find src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src -name '*.rs' -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
bash "$p/build.sh" precompile-a
bash "$p/build.sh" precompile-b
python3 -B "$p/census.py" work/precompile-a work/precompile-b
for pair in '3cda570 3cdad8b' '3881700 38818d5' '3dcd440 3dcda39' '353be00 353c8af' '3da5d30 3da5dea' '38ef050 38ef0a6' '4376650 437687d' '36f55a0 36f56bc'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write to regenerate the census. For initial registration use
`python3 -B "$p/register.py"` then `make catalogue`.

## Evidence

ELF virtual addresses, ends exclusive. At 0x3cda6f1 an unsigned length
at +24 of at most 63 skips promotion. Fallthrough copies 32 bytes,
resets the original container to (0,8,0,0) and calls 0x3881700 at
0x3cda733 with stack offsets +144 and +16. The collector first calls
0x3dcd440. Zero rows give an empty tree and a call to 0x3da5d30.
One row bypasses sorting. At 0x3881843 the cutoff is 21. Lengths
2..20 use 0x4376650 while larger inputs use slot 0x64e5170 pointing
to 0x36f55a0. The leaf request is 984 bytes, parent at +528 and
count at +978. The end pointer uses stride 88. At 0x38817e5 the
collector calls 0x353be00. Cleanup paths call 0x38ef050.

## Implementation and comparison

[lib.rs](lib.rs) models a key containing Bytes and a u64 and a four-way
result with one payload containing gas and Bytes. The layout hypothesis
comes from [the RE-008 row models](../RE-008-node115-vendored-p02-decoders/harness/l/src/rows.rs).
Rust supplies BTreeMap::from_iter over VecDeque::IntoIter. Private names,
field meaning and original compilation boundaries remain inferred.

| ELF range | FDE record | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x3881700..0x38818d5 | 0x1215de0 | 414/469 | 409/409 |
| 0x353be00..0x353c8af | 0x11e5808 | 2628/2735 | 2627/2627 |
| 0x3da5d30..0x3da5dea | 0x1269ad4 | 170/186 | 170/170 |
| 0x38ef050..0x38ef0a6 | 0x1220e50 | 71/86 | 70/70 |
| 0x4376650..0x437687d | 0xea4594 | 549/557 | 549/549 |

Both 12-unit builds agree. [bodies.bin](bodies.bin) retains the unlinked
root. [census.json](census.json) records target bytes, helper comparisons,
caller, field offsets and resolutions. The 15 four-byte PLT32 or GOTPCREL
fields have addend -4. The verifier checks each symbol, target displacement,
GOT resolution and unwind PLT import. It checks CFI and applicable LSDA
bytes including the root LSDA at 0x2cbe0c. The root object FDE has four
extra trailing DW_CFA_nop bytes. The bulk loader adds PC32 data references,
including assertions and Locations. Both cleanup calls reference the same local vector drop glue section.
Only that definition enters the helper comparison.

Changing to six codegen units gives 465 bytes. The verifier rejects a
one-byte shift, either length change, bit flips at every position and
redirecting the sort operand from its GOT slot to its code address.

## Results and limitations

One new relocation-qualified dependency window. No caller, helper or
gate credit. The vector collector emitted 682 versus 1529 bytes and
driftsort emitted 268 versus 284. Their complete bytes are retained.
Next test whether splitting out the iterator's drop implementation
reproduces the longer vector collector. Transitive calls, dynamic imports,
data and vtable closure, CIE placement, allocator identity, runtime
behavior and whole-ELF identity remain open.

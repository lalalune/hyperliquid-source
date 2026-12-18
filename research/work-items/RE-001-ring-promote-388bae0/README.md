# RE-001 #3906 · Ring promotion at 0x388bae0

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bd360d658b. The [registered L1Map insert](../RE-001-node115-alt-l1map-insert/)
at 0x3cdd240 reaches a previously uncompared collector. Does a standard
Rust build reproduce its direct small-sort call and indirect large-sort call?

## Reproduce

Use fresh ignored output paths at the repository root. Static only.
[build.sh](build.sh) compiles [lib.rs](lib.rs) as an rlib and feeds it
to a thin-LTO driver with 12 codegen units, -O, overflow checks, v0
symbols and the Linux x86-64 rustc 1.95.0 sysroot. The driver retains
the exported anchor. The linker is true. No binary executes, no crate
download or LLVM edits are needed. [offline.log](offline.log) records
versions, reused dependencies and results.

```sh
p=research/work-items/RE-001-ring-promote-388bae0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" ring-a
bash "$p/build.sh" ring-b
python3 -B "$p/census.py" work/ring-a work/ring-b
t=artifacts/node/115/hl-node
for pair in '3cdd240 3cdd6f9' '388bae0 388bc80' '3daf870 3dafb32' '3564290 3564b5f' '4370370 437042f' '36e6fa0 36e70a7'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 "$t"
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate records append --write to the census command. For registration
run `python3 -B "$p/register.py"` and `make catalogue`.

## Evidence

ELF VAs, exclusive ends. The length test at 0x3cdd3e8 uses unsigned
>=64. The caller copies 32 bytes, resets the original to (0,8,0,0)
and calls 0x388bae0 at 0x3cdd431. At 0x388bb0c the collector calls
0x3daf870. Zero rows produce an empty tree. One row bypasses sorting.
The comparison at 0x388bc0b sends 2..20 to insertion sort at 0x4370370
and 21 or more via slot 0x64e9088 to 0x36e6fa0. Only this last path
is expected on ordinary promotion. The initial leaf request is 456 bytes.
0x388bbb3 calls 0x3564290 to bulk load sorted rows. The return stores
a root and length. Both normal and unwind paths release storage.

## Implementation and comparison

Use the caller's representative u64 key and Option<[u64;3]> value.
The probe keeps BTreeMap::from_iter over VecDeque::IntoIter visible.
An earlier single-crate build emitted 415 bytes with a direct large-sort
call. Compiling through the rlib gives the target GOT call without
overriding visibility. Original crate boundaries and private types remain
open. The equal-stride plain [u64;4] value control gives 419 bytes.

| ELF range | FDE record | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x388bae0..0x388bc80 | 0x12178bc | 382/416 | 380/380 |
| 0x3564290..0x3564b5f | 0x11e6fa4 | 2147/2255 | 2147/2147 |
| 0x4370370..0x437042f | 0xea34ac | 191/191 | 191/191 |
| 0x36e6fa0..0x36e70a7 | 0x11f66f4 | 232/263 | 231/231 |

[Source body](bodies.bin) and [census](census.json) retain raw target,
helpers, caller, operand offsets, destinations, FDEs, CFI and applicable
LSDA bytes. Four-byte PLT32 or GOTPCREL fields in the root have addend
-4. The verifier checks symbols, resolved destinations, GOT addends and
the unwind PLT import. It rejects a shifted start, both length changes,
bit flips at every byte and substituting the large-sort code address for
its slot. The helper records also include PC32 data references and the
bulk loader's assertions and Locations. The large-sort object FDE has
four extra trailing DW_CFA_nop bytes.

## Results and limitations

One new relocation-qualified window. No second credit for the caller
or helpers. The vector collector is a complete extent miss in this
build (450 versus 706 bytes). [Earlier independent builds](../RE-002-node115-alloc-ring-row-units/)
cover that target separately. Next vary the ring iterator's compilation
unit to bring that match into this build. Deeper sort calls, dynamic
imports, allocator implementation, CIE placement, full data and vtable
identity, runtime behavior and whole-ELF identity remain unresolved.
No gate change.

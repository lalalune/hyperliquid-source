# RE-001 #3906 · Column family handle tree at 0x38f8cd0

Foundation Rust core dependency in the storage path. Sole target Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on bf7b68e049 and the comparison approach of RE-001-vector-drains-393bb00.
This addresses the 255 vs 965 byte family tree mismatch preserved in
RE-009-node115-native-hub-fold/validation.txt. One FDE, no gate change.

## Reproduce

From repository root on Linux, with fresh output names under work.
Static only. The independent MIT probe imports the RE-001-node115-l1map-sampler
allocator model and uses only rustc sysroot crates. The native function
is declared via FFI. No executable is linked or run. The comparator
imports the ELF model through RE-001-map-evm-state-378eb40.

```sh
p=research/work-items/RE-001-family-tree-38f8cd0
rustc +1.95.0 -Vv
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum research/work-items/RE-001-node115-l1map-sampler/jem.rs research/work-items/RE-002-node115-rocksdb-snappy-text-tail/linked-code.bin research/work-items/RE-001-map-evm-state-378eb40/census.py
bash "$p/build.sh" family-a
bash "$p/build.sh" family-b
python3 -B "$p/census.py" work/family-a work/family-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first capture added --write. Initial registration only used
`python3 -B "$p/register.py"` and `make catalogue`. Versions, input hashes
and comparison results are in offline.log. census.json contains raw target
hex, operand bindings, control hashes, callers, native callee, CFI and LSDA.
bodies.bin is the full compiled Rust function.

## Evidence

ELF VA [0x38f8cd0, 0x38f9095) from .eh_frame. The 351-byte parent
at 0x38fbf60 sets r15 to input +72, calls clear at 0x38fbf73, then
passes r15 at 0x38fbf85 and on the cleanup path at 0x38fc024.
The tree reads root, height and length at 0, 8 and 16. Null root
or zero length bypasses the element loop. Leaf length is at +362.
Node sizes supplied to sized free are 368 and 464 bytes. At 0x38f8f15
the key capacity is read from node +8 +24 times the index. A nonzero
capacity releases the key allocation before 0x38f8d27 loads the handle
from node +272 +8 times that index. The call at 0x38f8d2f uses GOT slot
0x64e20a0, RELATIVE to 0x5d343c0. The 36 native bytes agree raw with
the previously linked rocksdb_column_family_handle_destroy in
RE-002-node115-rocksdb-snappy-text-tail. No repeat credit.
This supports a BTreeMap of String and a pointer-sized owned handle.
Exact source names, UTF-8 validity and pointer niche use remain inferred.

## Implementation and comparison

Two fresh builds, rustc 1.95.0 -O, overflow checks, ThinLTO, two codegen
units. Complete STT_FUNC. 929/965 raw, 929/929 outside seven GOTPCREL
and two PC32 Location fields, each four bytes with addend -4. Every
destination must resolve, including both navigate.rs file paths and
coordinates (600:48 and 198:39), deallocation and unwrap failure.
Zero raw-identical, one relocation-qualified, zero unmatched of one.
Both builds agree on all saved records. One unit yields 949 bytes,
four units separate a 255-byte Drop method. These are negative controls
for this probe and do not recover production partitioning.
Redirecting destroy to the deallocator, flipping a bit at every byte,
shifting one byte, truncating and extending by one all fail comparison.

## Results and limitations

The 20-byte LSDA agrees. The 108-byte object FDE and 104-byte target
FDE have matching code range, augmentation size and CFI after accounting
for placement fields and four extra trailing DW_CFA_nop bytes in the object.
CIE, personality, final link, panic and allocator bodies remain open.
No Rust vtable operand in this body. The native destructor has an indirect
call through slot +8 whose runtime destination remains unknown. This
does not establish a combined hub build, live database behavior or ELF
identity. Next test the same map in the full storage hub build.

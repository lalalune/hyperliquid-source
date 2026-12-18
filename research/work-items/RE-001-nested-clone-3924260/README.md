# RE-001 #3906 · Recursive clone of a nested BTreeMap

Foundation, rust-alloc dependency, Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 73c2ce47b6908ca3ffa81cfea3907d9ee4872574. Does the call at
0x3d1d973 copy a map with another tree inside each value? One complete
FDE compared. No first-party credit or gate change.

## Reproduce

Run at repository root with fresh work directories. Static only. The MIT
probe uses the installed Rust sysroot and the compile-only allocator
model in RE-001-node115-l1map-sampler. No Cargo dependencies. The linker
sink leaves ThinLTO objects. The checker reuses the unwind reader and
comparison in RE-001-vector-drains-393bb00 and the ELF model imported
through RE-001-map-evm-state-378eb40. Tool versions and hashes in offline.log.

```sh
p=research/work-items/RE-001-nested-clone-3924260
rustc +1.95.0 -Vv
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum research/work-items/RE-001-node115-l1map-sampler/jem.rs research/work-items/RE-001-vector-drains-393bb00/census.py research/work-items/RE-001-map-evm-state-378eb40/census.py
bash "$p/build.sh" nested-a
bash "$p/build.sh" nested-b
python3 -B "$p/census.py" work/nested-a work/nested-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Capture used i28/a and i28/b with --write on the initial census.
Initial registration used `python3 -B "$p/register.py"` then `make catalogue`.

## Evidence

ELF VAs, exclusive end from .eh_frame. The caller in 0x3d1d8f0 passes
the height in rdx and a stack result in rdi. Inside 0x3924260..0x39247da
the nonzero-height path clones the left child at 0x3924298 and subsequent
children at 0x39243c8. Both self-calls are fixed in the object. Internal
nodes allocate 592 bytes and leaves 496. Child pointers start at +496.
The length at +494 is checked against 11 before insertion. The two loops
read keys in 20-byte steps from +272 and values in 24-byte steps from +8.
For zero inner length they produce an empty tree. Otherwise they check
for a root and call 0x3925ee0 at 0x3924374 or 0x3924596. That function
copies 4-byte keys from +8 and allocates 56 or 152 bytes per node.

## Implementation and comparison

Two clean rustc 1.95.0 builds, -O, overflow checks, ThinLTO, two codegen
units. census.json contains both sides of helper comparisons, the caller,
target bytes and every operand. bodies.bin holds the full unlinked outer
clone. Only that first row enters the registry. Each range matches a
whole STT_FUNC. The remaining rows check existing helpers in this build.

| ELF start | Role | Raw equal | Equal outside fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: |
| 3924260 | Outer clone | 1274/1402 | 1262/1262 | 124 |
| 3925ee0 | Inner clone | 685/772 | 680/680 | 76 |
| 3930d60 | Inner drop | 706/730 | 706/706 | 16 |
| 38f0e60 | Outer drop | 187/206 | 182/182 | 40 |
| 3904b80 | Iterator step | 906/938 | 906/906 | 20 |
| 38f4ea0 | Cleanup guard | 91/98 | 86/86 | absent |

Only the 35 four-byte PC32, PLT32 and GOTPCREL fields with addend -4
are excluded in the outer row. Each must resolve to its expected address.
The checks include GOT relative addends, the _Unwind_Resume PLT import,
two assertion strings and complete source paths, lines and columns for
map.rs, node.rs and navigate.rs. FDE ranges, augmentation lengths, CFI
and the listed LSDA bytes agree. CIE and pointer placement are excluded.
Controls reject a bit change at every byte, either one-byte length error,
a shifted start and redirecting the inner call to the outer clone even
though the latter leaves all unmasked bytes intact.

## Results and limitations

One relocation-qualified window, zero raw-identical windows. Wrapping
BTreeMap<u32, ()> in a derived Clone newtype reproduces the extra
temporary copy of its three words. The bare tree gives 1353 bytes.
A wrapped BTreeSet<u32> also gives identical outer object bytes and
relocation geometry with a different zero-sized value type. These are
layout models. The observations leave original types, key interpretation
and source-level wrappers unresolved. No vtable operand occurs here.
Allocator and panic bodies, personality, linked placement, whole ELF
and runtime behavior remain open. Next trace insertions into the inner
tree from the caller's producers to distinguish the value semantics.

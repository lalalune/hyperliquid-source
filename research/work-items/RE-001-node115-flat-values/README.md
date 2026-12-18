# RE-001 #3929 | Flattening 32-byte records at 0x22b3f00

Consensus allocation, rust-core dependency. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 508795492c. Can the blank-attribution S3 row 16983 be
reproduced by a standard FlatMap over a hybrid map's values?

## Evidence

ELF VAs, end exclusive. The only .text E8 references found are 0x22bca02
and 0x22bcbf5, both instruction-aligned within 0x22bc9a0..0x22bce46.
The first passes output rsp+0x90 and iterator rsp+0x20. The caller checks
the output byte against 1 and divides the active byte span by 32 at
0x22bca23. The step at 0x22b3f00..0x22b40b8 copies two unaligned 16-byte
halves behind that tag. It advances the active slice at +0x48 by 32
and checks the fallback slice at +0x58 after outer exhaustion.

At 0x22b3fa3 the deque advances by 408 and takes the value at +32.
The new slice comes from value+8 and value+16 at 0x22b3fd0. Empty slices
repeat the outer step. For tree rows, the two calls target 0x238f9a0.
The helper computes 376 times index and 32 times index at 0x238fb71.
The compiler's tree helper has the same stride instructions. Its full
length is 523 versus 555, so it is excluded. The separate registered
node115-w20-sysroot-mono-238f9a0 comparison is untouched.

The only direct collector calls found are at 0x2e18349 and 0x2e2121e.
The former is in 0x2e157c0, where the checker also validates the
[consensus mempool Location](../RE-001-node115-loc-edge-2e179b0/)
at 0x2e179b0 via 0x6451bb8, line 516 column 38. Both callers initialize
the two optional slice cursors to empty at +0x48 and +0x58. The latter
also multiplies the indices by 408 at 0x2e211a3..0x2e211be. These sites
support a consensus allocation of the core instantiation.

## Implementation and comparison

The independent Rust probe uses VecDeque or BTreeMap iteration, a values
projection and flat_map of a copied slice iterator. The leading vector
and remaining 352 bytes model observed layout. Neither the original
types, the purpose of the bytes nor exclusive ownership
is established. Removing FusedIterator produces a 447-byte negative.

Two ThinLTO builds reproduce the same selected objects. The single
440-byte STT_FUNC matches the complete FDE outside two R_X86_64_PLT32
fields at +0x66 and +0x109 (four bytes each, addend -4). Both name
btree_map::Iter::next. Census checks the original direct destinations.
434/440 raw bytes and 432/432 non-relocation bytes agree. Zero raw
windows, one relocation-qualified, zero unmatched for the one selected
step. No placed bytes or further matching FDE under these masks.
The CIE and FDE program agree, with link references excluded. No LSDA,
vtable or separate data relocation in the step. The checker rejects a
short body, changed opcode and redirected masked call. See census.json
for the two frames, xrefs, compiler identity, hashes and difference
offsets. bodies.bin holds the unlinked compiler section.

## Reproduce

From the checkout root, Python 3.12, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (LLVM 22.1.2). No external Rust dependencies or target
execution. census.py adapts the ELF checks from RE-001-node115-heap-rows.
It runs the exact command in census.json in fresh directories under work/.

```sh
p=research/work-items/RE-001-node115-flat-values
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate using `python3 -B "$p/census.py" --generate --register` then
`make catalogue`. No acceptance gate changes. Next trace the collector's
consumer to identify the 32-byte records and the remaining value fields.

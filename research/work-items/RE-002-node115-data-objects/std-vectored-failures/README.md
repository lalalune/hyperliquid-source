# RE-002 #11363 · What does stderr return when writev makes no progress?

Foundation / rust-std, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7437a9d5b561b0bd822e3c3a51639c38c1de95c4. Static only.

## Evidence

Change types: non-ui

Proof of change: node115-sysroot-data-64c39a8 and
node115-lib-deplocation-64c36c0 already cover the two zero-pointer
structures. Compare their previously uncovered ELF64 RELATIVE records
from the compiler's separate R_X86_64_64 references. Propose only these
two .rela.dyn windows. Coordinates are ELF VAs.

| Record | Slot | Linked destination | Size of referent |
|---|---|---|---|
|0xfbfb8|0x64c39a8|0x949bf3|28|
|0xfbbc8|0x64c36c0|0x431c85|89 including NUL|

Runtime logs: records.json preserves the offline build hashes, FDE row,
relocations, linked and target instructions, data and controls. Window
offsets refer to decoded linked.hex. The caller identity follows the
std-hook-writers stderr table and the emitted write_all_vectored symbol.

The call through R12 at 0x5cad378 uses the writev binding. Zero at
0x5cad38d takes 0f 84 97 00 00 00 to 0x5cad42d. The LEA there returns
the static object in RAX via 0x5cad43d. Its length is 28, trailing word
23, and the linked slice reads "failed to write whole buffer".

Subtracting RAX from the current slice length at 0x5cad3e1 has a borrow
edge (72 79) to 0x5cad45f. RDI receives 0x949a4e ("advancing IoSlice
beyond its length"), RDX the iovec.rs location (31,13), ESI 71.
The other diagnostic at 0x5cad478 uses 0x949a27, io/mod.rs and ESI 79.
These operands agree with twice the literal lengths plus one. Both
indirect calls use 0x64df6b8. No claim of runtime reachability.

## Reproduce

From root on Linux x86-64 with Python 3.12.3, GNU binutils 2.42, rustc
1.95.0 (59807616e), bundled rust-lld and std-default-hook's existing
licensed std, libgcc and allocator inputs.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-vectored-failures
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/vect11363.json
cmp work/vect11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Test results: Two independent ThinLTO builds agree using std-default-hook's
opt 3, 16 CGUs, overflow checks and PIE link without relaxation, allowing
unresolved symbols. The full 449-byte FDE agrees outside twelve four-byte
PC32, GOTPCREL and PLT32 fields (401 bytes). All six PC32 LEAs also match
in full. Nineteen bytes differ in remaining fields. Both records match
all 48 bytes with no mask. Four endpoint flips fail. Moving the error
text by one and using pool origin 0x430000 instead of 0x431bfd preserves
both structure bodies but fails both relocation comparisons.

## Results and limitations

The input pool reference +0x710 becomes +0x88 after merging. Pool and
object placements are conditional on observed addresses. Global layout,
import resolution and whole-ELF equivalence remain open. No gate requested.
Next test whether one GOT placement reproduces both path Components
callers of slice_index_fail and their four adjacent Location records.

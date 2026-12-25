# RE-001 #3906 · Address map slice cleanup at 0x2315b70

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at reference 42138cc37c. Foundation research allocation
follows the [map collector](../RE-001-node115-last-row-2db01c0/)
and its [entry cleanup](../RE-001-node115-snapshot-row-drops/).
This is shared rust-core code. The seven-component inventory's info-api
lead reflects downstream use. No first-party credit or gate change.

## Observations

All addresses are ELF VAs. The 80-byte-row collector at 0x2daff70
calls 0x23b5a10 at 0x2daffda. Its empty path supplies the pointer in
RDI, clears ESI and calls 0x2315b70 at 0x23b5b16. The list destructor
at 0x2e4bdc0 and its [unwind guard](../RE-001-node115-list-guard/)
also call it at 0x2e4be34 and 0x2df16c4. The verifier decodes all
four edges from the caller FDEs. Indirect callers remain unknown.

The FDE [0x2315b70, 0x2315ceb) returns immediately for length zero.
For each 80-byte entry it compares the word at +24 against signed
minimum plus two at 0x2315bda. The two lower values skip cleanup.
Otherwise it releases a nonempty allocation at +32 and visits 88-byte
rows through +56 and +64. The NEG at 0x2315c29 sends signed minimum
to the tree destructor at 0x2474870. Zero skips deallocation. Other
capacities are multiplied by 32 for deallocation. The exceptional
path finishes inner rows via 0x230e5c0 and remaining outer entries
via 0x2312e20 before resuming at 0x63f0a50.

## Reconstruction and controls

[main.rs](main.rs) independently models the layout with two empty
variants and a String, Vec and scalar payload. It reuses the MIT
allocator shim from RE-001-node115-oracle-row-cleanup. The exported
functions retain drop glue for Rust slices, entries and trees.
The ownership and size model reproduces the observed operations.
Field names, original key type, payload identity and crate split
are inferred or unknown.

The prior list guard's slice probe measured 378 bytes. With two
ThinLTO units and threshold 445, the default constant hoisting
control here emits 412 bytes. It hoists signed minimum and derives
the other constant with an add. Requiring three uses for rebasing
leaves the comparison literal in the loop and produces the NEG
overflow test. This is a sufficient compiler configuration. The
target build flags remain unknown.

Two builds agree on the full compiler symbol in [slice.bin](slice.bin).
[comparison.json](comparison.json) preserves target and control bytes,
hashes, relocation offsets, callers and helper comparisons. 340/379
bytes agree raw and 339/339 outside ten four-byte ELF fields with
addend -4. All four PLT32 destinations and six GOTPCREL operands
are checked. The GOT slots resolve to 0x635de30 and 0x1680cab.
Normalized CIE, CFA and 33 LSDA bytes agree. The same comparison
over 135,313 FDEs finds one qualified hit among 122 same-length
extents. Shifts ±1, truncation, extension, the default build and
one-bit changes at each byte including displacements fail.

0x2312e20 and 0x2474870 agree outside their own relocation fields.
The tree CFA differs in padding. The 39-byte inner row helper at
0x230e5c0 has 22 differing unmasked bytes despite equal frame
metadata. None receives new credit. Transitive helper bindings,
allocator internals, panic runtime and whole-ELF placement remain open.
No vtable load identified here. Next check the Vec versus slice drop
call in the 462-byte tree collector at 0x23b5a10.

## Reproduce

Use Linux x86-64, Python 3.12 with Capstone 5 and rustc 1.95.0.
[build.sh](build.sh) invokes rustc directly with linking disabled.
No captured executable or compiler output runs. Start with fresh
output paths. The expected output is [offline.log](offline.log).

```sh
s=research/work-items/RE-001-node115-snapshot-slice-2315b70
for i in a b; do bash "$s/build.sh" work/slice86$i; done
python3 -B "$s/check.py" work/slice86{a,b} | diff -u "$s/offline.log" -
(cd "$s" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write for comparison regeneration or --register for the
rust-core shard. Run make catalogue after registration.

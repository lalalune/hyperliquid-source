# RE-001 #3929 · Removing duplicate hardforks before insertion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b157bfe957 with the adjacent Genesis and account cleanup probes.
Foundation allocation, rust-alloc dependency. Can an ordinary Rust retain
predicate explain the two loops at 0x5bcf360, including their cleanup?

## Evidence

The S3 row with empty attribution is one .text FDE [0x5bcf360, 0x5bcf583).
All addresses are ELF VAs. The [earlier insert analysis](../RE-002-i3929-zforks-behavior-emulation/)
identified the deduplication step. This packet uses static reads only.
At 0x5bd51b9 the [insert caller](../RE-001-node115-reth-builder-cleanup/)
saves the tag byte on the stack and passes its address in RSI at the
0x5bd51c2 call. It then addresses the map at +24 and calls 0x5bd18f0.

* Empty vectors exit at 0x5bcf37a before reading the tag. At 0x5bcf3c8
  and 0x5bcf45a the call through slot +48 gets the row's string. Both
  paths test the length first, then use bcmp through 0x64df9f8.
* The first equal name leads to 0x5bcf0e0 at 0x5bcf3ee. The second
  loop moves surviving 72-byte rows into the gap, drops later matches
  inline, and updates length at 0x5bcf4db. On unwind, the call via
  0x64df568 at 0x5bcf569 moves the unprocessed tail before resuming.
* The probe decodes all 25 R_X86_64_64 object references plus addends
  and lengths. The strings agree in tag order with the target's length
  and RELATIVE pointer tables at 0x940ab8 and 0x64be498, the caller's
  separate pair, and both [vtable name methods](../RE-001-node115-reth-seal-clones/).
  The output lists all four pairs. The table comparison distinguishes
  equal-length tags such as Cancun and Prague.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, GNU ar 2.42, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33. From the repository root run

```sh
p=research/work-items/RE-001-node115-reth-fork-retain
for d in work/keep-a work/keep-b; do
  python3 -B "$p/replay.py" --check "$d" >"$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The [account probe](../RE-001-node115-genesis-account-cleanup/) supplies
compile_objects and the comparator. It builds the locked Genesis dependencies
offline for tikv-jemallocator 0.6.0 and compiles keep.rs as an optimized
rlib with overflow checks and 16 codegen units. Generation uses --record
then --register in place of --check, followed by make catalogue.

## Comparison and gaps

Two builds reproduce one relocation-qualified body, zero raw-equal bodies.
518/547 bytes agree raw, 511/511 outside nine four-byte fields. The
PC32, PLT32 and GOTPCREL fields have addend -4. comparison.json lists
every offset, destination and difference. The verifier checks all nine
destinations, including the allocator slot, both imported memory functions
and the resume PLT entry. The full 40-byte LSDA at 0x3fc6dc agrees.
Row drop independently agrees on 118/118 bytes outside three fields
and on its 12-byte LSDA, with no additional registration. Both bodies
reject a changed instruction, displacement, extent or exception table.

The inferred trait models the name slot. Other methods, concrete payload
types, all possible dynamic callees, CFI and linked placement remain open.
No gate claim. Next test the builder's lookup of Paris at 0x5bccf90.

# RE-001 #3929 · Last strong reference to the chain specification

Foundation dependencies on Linux x86-64 node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 33bcdcf2be plus the Genesis and account cleanup probes. Question
for the three empty-owner S3 rows at 0x5bd45f0 through 0x5bd4a03
is whether one Rust layout explains all normal and exceptional drops.

## Observations

ELF VAs, exclusive ends. The FDE [0x434daa0, 0x434dc93) decrements
the strong count at 0x434dbcd and 0x434dc59, both lock-prefixed.
When it reaches zero the calls at 0x434dbdb and 0x434dc67 go through
0x64e6e78 (RELATIVE to 0x5bd46e0). The slow path [0x5bd46e0, 0x5bd4a03)
reads the allocation pointer and drops the following fields in order.

| Allocation offset | Evidence |
| --- | --- |
| 0x10 | The [Genesis](../RE-001-node115-reth-genesis-drop/) maps at +0x2c0, +0x2d8, buffer at +0x50 and accounts at +0x320 reproduce including calls and order. |
| 0x3d0 | At 0x5bd47dd a second buffer vtable is read, consistent with the [header](../RE-001-node115-reth-seal-clones/) at 0x390 plus 0x40. |
| 0x720 | 0x5bd4806 calls the same 72-byte row vector drop as the [builder](../RE-001-node115-reth-builder-cleanup/), then 0x5bd4831 drops the map at 0x738. |
| 0x6f0 | 0x5bd4836 tests a word. Nonzero calls the 48-byte row vector drop at 0x5bcf7d0, then conditionally frees capacity times 48. |
| 0x810 | 0x5bd486e checks capacity and conditionally deallocates capacity times 80. |

At 0x5bd4897 and 0x5bd49d6 the weak count at +8 is decremented.
The final release passes 0x880 bytes to the allocator, with a -1
pointer bypass. The landing pad calls [0x5bd4660, 0x5bd46d4)
at 0x5bd499e and [0x5bd45f0, 0x5bd4657) at 0x5bd49aa. The
former is a separate FDE from 0x5bce700. Its raw object code
matches the builder helper, and it binds to the same vector and
tree destructors. The two addresses each have a separate caller.
No duplicate entry is added for the earlier helper.

## Interpretation

The layout is consistent with Arc of a reth chain specification.
The 16-byte count prefix and 0x870-byte payload fit. The fee
parameter enum and its boxed trait objects are inferred. Debug
stands for the trait object layout. The UnsafeCell wrapper controls
field placement in this probe. It does not establish interior
mutability in the original. The header stand-in includes adjacent
non-dropping fields. Names, padding contents, 80-byte row semantics,
indirect Bytes destructor targets and original source are unknown.

## Reproduction

Linux x86-64, rustc and Cargo 1.95.0, GNU ar 2.42, Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7. From repository root run

```sh
p=research/work-items/RE-001-node115-reth-spec-drop
for d in work/spec-a work/spec-b; do
  python3 -B "$p/replay.py" --check "$d" >"$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The [account probe](../RE-001-node115-genesis-account-cleanup/)
supplies compile_objects and the comparator. The Genesis manifest
and lockfile supply bytes 1.11.1, serde_json 1.0.154 and
tikv-jemallocator 0.6.0. spec.rs includes the Genesis model.
Optimized Rust library, overflow checks, 16 codegen units, no
execution. Generation uses --record then --register instead of
--check, followed by make catalogue.

## Comparison and gaps

Two builds reproduce 3/3 relocation-qualified extents and 0 raw
matches. 895/1,022 bytes match raw and 874/874 match outside
37 four-byte PLT32 and GOTPCREL fields with -4 addends. The 12,
28 and 100 bytes of LSDA at 0x3fca18, 0x3fca24 and 0x3fca40
respectively match in full. records.json retains raw offsets, symbol
bindings and uncredited internal helper comparisons. Every body
rejects instruction, displacement, truncation and LSDA controls.
A nested table aggregate gave a 589-byte slow path. An 8-bit tag
gave 802 bytes and a byte comparison at 0x5bd4836.

No CFI or linked placement claim. Secondary helper relocations
remain open. No gate change. Next compare the field writes in
0x5bccf90 against these destruction offsets.

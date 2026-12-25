# RE-002 #11363 · Which RefCell error reaches each padding path?

Foundation, licensed Rust core dependency, Linux x86-64 node #115 only.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference aeb09e017fbe33f8b037cf4ad807d86d4de61a85.

## Evidence

Change types: non-ui

Proof of change: The writer ThinLTO probe retained only BorrowMutError.
The rustc sysroot object retains both branches. The earlier core-string-pad
comparison left relocation fields out of the body comparison. These links
check the complete bodies and four GOT pairs missing from the base catalogue.

| ELF VA user | GOT slot | RELATIVE VA | Destination |
| --- | --- | --- | --- |
| 0x1680b70 | 0x64e1f08 | 0x13c410 | 0x168a570 BorrowMutError Display |
| 0x1680ba0 | 0x64e1f10 | 0x13c428 | 0x168a550 BorrowError Display |
| both Display methods | 0x64df720 | 0x1350f0 | 0x167fa70 Formatter pad |
| pad | 0x64e1ee0 | 0x13c398 | 0x1681020 do_count_chars |

Both 47-byte wrappers use the two-byte format at 0x43b857 and panic_fmt
through 0x64df6b8. Their distinct Display arguments pass respectively
24 bytes from 0x47924e and 32 from 0x457fe0. Both 21-byte methods tail
jump to pad. Pad and the count helper share vectors at 0x455d90 and
0x455ff0 despite distinct object offsets. The four signed pad switch
entries at 0x46d78c also agree, including identical first and last cases.

Runtime logs: records.json contains the archive and object hashes, readelf
records, complete trial and placed bytes, FDE rows, controls and offsets
into decoded linked.hex.

## Reproduce

From the repository root with Python 3.12.3, binutils 2.42 and Linux
x86-64 rustc 1.95.0 (59807616e) with bundled rust-lld. Rust core keeps
its upstream license. Two fresh extractions and link runs use one shipped
rlib. No source rebuild or target execution.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/core-refcell-pad
python3 "$p/replay.py" >work/cell11363.json
cmp work/cell11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Reuse core-assert-operators/link via its replay.py. The trial GOT at
0x6500000 measures slot offsets. One origin 0x64e1db0 places both Display
slots together. The other three origins and individual vector placements
are recorded in links and vectors. Replace only the listed disp32 fields
with linked fields from those placements. No target substitutions or masks.
Swapping the two Display placements preserves the callers and GOT words
but both RELATIVE records change. All 16 endpoint flips differ.

## Results and limitations

Test results: Both runs agree. Six trial bodies differ and all six placed
FDEs match (2,665 bytes). Seven rodata references or tables match by
content. Propose only the eight windows above (32 GOT and 96 RELATIVE
bytes). Base make catalogue-check failed on stale research/catalogue/components.json.
No additional code credit, global link order, runtime behavior or full gate
claim. Indirect writer targets remain receiver dependent. Next follow the
Option unwrap dispatch through 0x64df730 to panic.

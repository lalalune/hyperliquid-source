# RE-002 #11363 · std io formatting adapter dispatch

Foundation / rust-std, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8cc81718ad55dcc4c174d871de51fcc4891d3d66. Static comparison only.

## Evidence

Change types: non-ui

Proof of change: std-hook-writers matched the Vec and stderr writer
loads at ELF VAs 0x5caca41 and 0x5cad581. Their adapter tables already
have raw data coverage. This adds the compiler references, linked dynamic
records and reverse edges from the final methods, including the Cursor
specialization emitted in the same object. Propose these .rela.dyn ranges
only, four 24-byte RELATIVE entries per row.

| Inferred receiver | Table | write_str | write_char | write_fmt | Half-open record range |
|---|---|---|---|---|---|
| Cursor | 0x64c2de8 | 0x5ca5a90 | 0x5cacd00 | 0x5cace30 | 0xfb100..0xfb160 |
| Vec | 0x64c2e30 | 0x5ca5b30 | 0x5cace50 | 0x5cacf40 | 0xfb178..0xfb1d8 |
| stderr | 0x64c2ec0 | 0x5ca5c70 | 0x5cad190 | 0x5cad230 | 0xfb298..0xfb2f8 |

Runtime logs: records.json contains the compiler relocation blocks,
both sides of complete FDE comparisons, and offsets into decoded linked.hex.
All three drop slots reference the same Cursor-named section at 0x5c742f0.
Methods at +24/+32/+40 differ. Each +40 wrapper moves RDX to RCX,
RSI to RDX, loads its own table into RSI and tail jumps through 0x64df6f0
(target addend 0x1680500, separately studied in writer-core-format).

## Reproduce

Run from root on Linux x86-64 with Python 3.12.3, binutils 2.42 and
rustc 1.95.0 (59807616e) with bundled rust-lld. Reuse the licensed
std-default-hook build inputs, chrono-writer-relocations glue.rs and
allocator release dependencies. No captured code runs.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-format-adapters
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/i11363a.json
cmp work/i11363a.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Test results: Two ThinLTO builds agree (16 CGUs, opt 3, PIE, overflow
checks). Link via std-default-hook with no relaxation and unresolved symbols
allowed. Trial GOT origin 0x64d0000 gives one raw and nine normalized
matches across ten distinct FDEs, zero unmatched. Compare 1116/1236 bytes
outside four-byte PC32, GOTPCREL and PLT32 fields. A single second origin
0x64df5d0 makes all three 19-byte wrappers raw equal. All 288 proposed
bytes match without masks. All 24 endpoint flips fail. A cyclic permutation
of wrapper placements keeps all raw tables identical but changes all
three +40 records.

## Results and limitations

Layout is conditional on observed VAs. This does not recover global order,
all downstream calls, or the two other apparent tables at 0x64c2e60 and
0x64c2e90 absent from this probe. No gate requested. Next trace the shared
panic location at 0x64c2e18 to its compiler-emitted filename.

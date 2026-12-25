# RE-002 #11363 · Which std I/O locations share a merged filename?

Foundation, rust-std, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 309996757569326726f63e4bc611183eda047ca9.

## Evidence

Change types: non-ui

Proof of change: The catalogue already compares the four 24-byte
node115-lib-deplocation structures and node115-i11363-dobj-w1-43870c.
All four file pointers are zero on disk. Follow five compiler PC32 edges
from the functions below to their locations and four R_X86_64_64 edges
to one hidden 74-byte object. Propose only the four 24-byte .rela.dyn
records in the final column. All addresses are ELF VAs.

| Inferred caller | LEA | Location | Line, column | Record start |
|---|---|---|---|---|
| Vec and stderr write_fmt | 0x5caca68, 0x5cad5a8 | 0x64c2e18 | 648, 17 | 0xfb160 |
| File small_probe_read | 0x5c7fb28 | 0x64c3018 | 434, 49 | 0xfb430 |
| stderr write_all_vectored | 0x5cad47f | 0x64c36a8 | 1626, 13 | 0xfbbb0 |
| same | 0x5cad44c | 0x64c36d8 | 1624, 32 | 0xfbbe0 |

Runtime logs: records.json includes raw compiler references, FDE rows,
trial and target code, locations, filename, symbol, pool section and both
links' dynamic records. Window offsets index decoded linked.hex.
For example 48 8d 0d e9 34 84 00 at 0x5c7fb28 loads RCX with
0x64c3018. The writer pair loads RDX with the same location as each
other. Their identities follow std-hook-writers and its adapter bindings.

## Reproduce

From repository root with Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(59807616e) and bundled rust-lld on Linux x86-64. Use std-default-hook
inputs including chrono-writer-relocations glue.rs and the allocator
release build under their existing licenses. Static only.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-io-location-links
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/i11363b.json
cmp work/i11363b.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Test results: Two independent builds agree. ThinLTO, opt 3, PIE,
16 CGUs and overflow checks via std-default-hook. Its lld script allows
unresolved symbols and disables relaxation. All four full FDEs match
after masking four-byte PC32, GOTPCREL and PLT32 operands (914 of 1066
bytes checked, zero raw matches, zero unmatched). Separately require
unmasked equality of all five seven-byte location loads.

The compiler symbol starts at +0x221 in .rodata.str1.1. A trial link at
0x430000 yields addend 0x4302cf for every location. Using this measured
offset and the observed filename VA 0x43870c places the pool at 0x43843d.
All 74 bytes including NUL match, with 73 recorded as the slice length.
All 96 dynamic bytes match without masking. The trial origin preserves
every location body but fails all four addends. Eight endpoint flips fail.

## Results and limitations

The pool origin is conditional. This does not establish global string
order, unique identity from repeated location contents, full helper
closure or any gate. Next trace the adjacent 0x64c36c0 location and
0x949a4e message used by the third failure branch of write_all_vectored.

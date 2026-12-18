# RE-001 #3906 · L1Map insertion with an owned key or value

Foundation, static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7aa1d9f3c7`. RE-001-node115-alt-l1map-insert left
the tree-value instance open. All four complete functions now have
relocation-qualified comparisons. No gate or denominator change.

## Reproduce

At repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (LLVM 22.1.2), run

```sh
p=research/work-items/RE-001-node115-l1map-owned-row-inserts
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For initial capture use `python3 -Bu "$p/census.py" --write > "$p/offline.log" 2>&1`,
then `python3 -B "$p/register.py" --write` and `make catalogue`. Only the
model tests execute. No captured node or visor execution, network or
Cargo dependencies. The exact compiler invocations with temporary paths,
inputs, hashes and operand bytes are in offline.log.

## Evidence

All addresses are ELF VAs. Ends are exclusive. File offsets for these
text bodies are VA minus 0x1000. The replay verifies each direct E8 call
by decoding from its caller's FDE start and checking the destination.

| FDE range | FDE record | LSDA | Call sites | Raw | Equal outside fields |
| --- | --- | --- | --- | ---: | ---: |
| 0x3cdb2a0..0x3cdba01 | 0x124e8f8 | 0x2ffea4 | 0x44c1331 | 1805/1889 | 1801/1801 |
| 0x3cdfee0..0x3ce0675 | 0x124ede4 | 0x300160 | 0x38ba1fd, 0x38ba30e, 0x38ba41f | 1856/1941 | 1853/1853 |
| 0x4dd1000..0x4dd178e | 0x12f9970 | 0x378e34 | 0x560d7f5, 0x560db55 | 1851/1934 | 1842/1842 |
| 0x4dcfa90..0x4dd0010 | 0x12f9820 | 0x378d60 | 0x523e238, 0x523f298 | 1330/1408 | 1320/1320 |

At 0x3cdb2a0 the tree compares variable-length keys (+0x509..+0x52c).
The replacement at +0x687 reads the old byte into AL and writes the new
byte from BPL. The miss path sets AL to 7 at +0x62a. A seven-variant
enum with 7 as the absent result tag reproduces this, without establishing
the variant names or whether every value occurs in callers.

At 0x3cdfee0 the +0x519..+0x53c loop compares byte slices through
memcmp up to the shorter length, breaking ties by length. On a hit,
+0x58b..+0x5d8 frees the redundant key if allocated and swaps 32 bytes.
The miss result writes a zero dword at +16 (+0x675). A String key with a
32-byte value containing NonZeroU32 at +16 reproduces this layout. This
does not prove UTF-8, the source field names or the other fields' types.

At 0x4dd1000 the roles reverse. The +0x530..+0x555 tree comparison
uses 20-byte fixed keys. The old payload moves in 8- and 16-byte parts
at +0x5a1..+0x5ae. The vacant result uses the high-bit niche at +0x660.
The deallocation size at +0x189..+0x1a1 is the unscaled capacity. A
String value fits these observations, as could another owned byte buffer.

At 0x4dcfa90 both callers pass the result address in RDI, map in RSI,
key in RDX and incoming value address in RCX. Each tests the first
result word against zero. The tree length test at +0x31 uses 32.
The ring search at +0x169 and threshold 64 at +0x178 precede conversion
on a miss. The key copy at +0x226..+0x237 uses 16+4 bytes. Ring row
stride is 48 and its payload begins at +24 (+0x2bb..+0x2ca). Two index
panic sites resolve to the same Location at 0x649cc08,
`base/src/l1_map/entry.rs` line 64 column 17. Tree insertion at +0x46a
takes the original incoming address. Cleanup calls at +0x558 and +0x56d
reach 0x5242320. BTreeSet<u64> explains the 24-byte payload and drop.
Its exact inner type is unknown.

## Implementation and comparison

strings.rs and rows.rs reuse the MIT insertion model, compile-only
allocator driver and checked traversal from RE-001-node115-l1map-payload-inserts.
The first three layouts use 16 codegen units and LLVM inline threshold 275.
With threshold 225 the bodies are 1,141, 1,288 and 1,242 bytes respectively.
The tree uses six units. Its 16-unit control introduces an extra stack
copy before tree insertion and produces 1,442 bytes.

Two clean ThinLTO builds per layout give identical records and section
bytes. bodies.bin holds the four unlinked function sections.
census.json pins all 89 four-byte PC32, PLT32 and GOTPCREL fields and
their destinations. The replay checks instruction boundaries, literal
and Location contents, dynamic relocations, CFI (allowing relocated
pointers and trailing alignment nops) and 64/64/76/76-byte LSDAs. It
rejects truncation, extension and one low-bit flip at every byte.
Nine model tests cover empty strings, 31/32 demotion, replacement at
capacity, promotion on the next distinct key, last-byte ordering and
old-value return. No padding or trimming.

## Results and limitations

6,842/7,172 raw and 6,816/6,816 outside fields. Across the four traces
72 distinct supporting helper starts qualify, including 0x51f4100,
0x4c3e400 and 0x5242320. No helper or twin credit. Twelve compiled/target
extent differences are recorded in GAPS and the individual helper
records. Three equal-length failures are retained under iterator_gap.
At 0x3904070 the 938-byte iterator has 769 non-field differences from offset 23.
At 0x5253450 the 821-byte destructor differs in 19 non-field bytes
starting at offset 150. At 0x51dcf80 the 938-byte iterator differs in
770 starting at offset 23. Next compare those with a separate outer
iterator consumer. No vtable call was identified in the roots. External
library, allocator, panic, unwinder, complete caller semantics, integrated
layout and whole-node identity remain open.

# RE-002 #11390 • Shared adapter destruction and stream dispatch

Foundation, rust-std and rust-core, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 038c319366bd70b4d932b97ee26dea916d3c42e2. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Matching static runs with Python 3.12.3, pyelftools 0.33,
GNU ar 2.42 and published rustc 1.95.0 x86_64-unknown-linux-gnu artifacts
(MIT OR Apache-2.0). Replays stdout-write-all first. No new compilation
or captured execution.

    d=research/work-items/RE-002-node115-i11390-a/stdio-adapter-tables
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log uses the sibling writer format. TABLE includes
raw data and decimal (VA, RELATIVE type, addend) triples. CALLER records
the field VA, three preceding bytes plus field, and destination. CORE
includes the unchanged 448-byte std-census body.

Proof of change: The alt-seq-tuples-w2 window at 0x5c742f0..0x5c74301
was 15/17 raw. Libstd section 196 compares the word at +8 against zero,
returns for zero and otherwise advances the pointer by eight and tail jumps
at +11. Its PLT32 at +12 references section 225. The unlinked 172-byte
Error destructor cannot stand in for the target. Matching the symbol
before the LLVM suffix and checking the sysroot-thin linked 206-byte
body gives 0x5c74b90 and predicts all 17 bytes. Both tables use this
same glue despite the Cursor spelling in the emitted section name.

## Implementation and comparison

The callers at 0x5cab980 and 0x5caaba0 select 0x64c2e60 and 0x64c2e90.
Each 48-byte object table has size 16, alignment eight, and four
absolute relocations at 0/24/32/40. Check every dynamic writer against
the drop/write_str/write_char/write_fmt placements. At caller +190
both GOT references select core::fmt::write via 0x64df6f0. At +229
and +415 both select the Error destructor. In core, 0x1680534 loads
slot +24 into the spill used by calls at 0x1680575 and 0x16805c4.
The alternate load at 0x168068e feeds the tail jump at 0x16806a9.

Stderr write_str and write_char select StderrRaw at 0x5ca5e40.
Stdout selects StdoutLock at 0x5cab3b0. The write_fmt methods refer
back to their own tables. Swapped streams fail by extent or table
displacement. The nine write_str fields, nine write_char fields,
four write_fmt fields and one drop field all pass signed PC-relative
placement with addend -4, no masks. Adjacent destinations and sampled
bit flips fail. Seven bodies give 665/737 raw and 737/737 placed.
Seven FDEs give 248 bytes after CIE/PC/LSDA placement and four LSDAs
give 76 unchanged bytes.

## Results and limitations

Controller candidate node115-alt-seq-tuples-w2-5c742f0 for placed equality.
Review FDE and LSDA ranges for overlap. Six methods and table storage
already have comparisons. Count no duplicate coverage. This establishes
shared dispatch, without proving a unique source type, all callers, CIE
identity, dynamic behavior or any full gate. Next test the other three
RELATIVE references to this destructor at 0x64c2de8, 0x64c2e30 and
0x64c2ec0 against the four remaining object table candidates.

# RE-001 #3929 · Two sysroot table growth paths with four-word keys

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference b4b4381b85. Foundation allocation, rust-std dependency.
Static only. No gate request.

## Evidence

Two empty-owner rows in RE-001-node115-fde-residual-ledger-s3 resolve
to one compiled std HashMap specialization. All addresses are ELF VAs.
The .text file offset is VA minus 0x1000. Ends are exclusive.

| FDE | RELATIVE slot | Indirect calls | Raw | Outside relocations |
| --- | --- | --- | --- | --- |
| 0x4efb820..0x4efbdb6 | 0x64e6df0 | 0x2995695, 0x2a0a09f, 0x2a0aa86 | 1390/1430 | 1390/1390 |
| 0x4efd680..0x4efdc16 | 0x64e7040 | 0x2a3330c | 1390/1430 | 1390/1390 |

census.json retains the raw call contexts and decoded caller extents.
In 0x2995350 the two LEAs pass the table at +0x68 and the hash state
at +0x88. This agrees with the BLOCKHASH cache path in
RE-011-blockhash-create-frame-115. In 0x2a098b0 the stack offsets
are +0x3e0 and +0x400. In 0x2a330e0 the LEA at 0x2a332ef adds 32 to
the incoming RSI, later passed in RDX alongside the table in RDI.
The two slots resolve to distinct FDEs. The sites are positive
witnesses and do not claim complete caller coverage.

At +0x63 both targets set ESI to 64 and call 0x4ef94a0 at +0x6b.
That capacity constructor matches separately at 400/428 raw and
400/400 outside its seven relocations. Its existing registration
gets no new credit. The grow loop scales the index by 64, hashes
four consecutive words from the beginning of the bucket with two
multiply and XOR folds at +0x119 and +0x127 and takes seven high
bits at +0x15e. Both resize and in-place paths use the same global
seed slot at 0x64dfa78, independently identified by the seed
initializers in RE-002-node115-hashbrown-seed-link. The 16 control
bytes at 0x454f80 are all 0x80. The capacity overflow message at
0x49bd80 and the Location at 0x641cc98 match the probe, including
/rust/deps/hashbrown-0.16.1/src/raw/mod.rs line 37 column 40.

## Interpretation and controls

The matching symbol is hashbrown RawTable::reserve_rehash from the
standard library. The harness uses foldhash 0.2.0 fast RandomState,
a tuple of four u64s and a four-word payload. These model the hashing
and movement of a 64-byte bucket. Other layouts may compile identically.
A second reserve with a smaller bucket keeps the capacity constructor
out of line. Omitting this extra instance in the exploratory build
produced 1693 bytes. The inline hint threshold is a probe parameter.
The allocator ABI harness is shared with RE-002-node115-json-pair-collect.

Both builds produce identical records. bodies.bin contains one unlinked
1430-byte body at offset zero. Neither of the two disjoint FDEs is
raw equal. The only masks are actual four-byte x86-64 PC32, PLT32 and
GOTPCREL fields with addend -4. Each destination is checked separately
against the compiler symbol and the recorded target address, slot or
data. A low-bit change to any displacement passes masked comparison
and fails its destination check. Flipping each stable byte separately
fails comparison. The CIE and CFA programs agree without LSDA and a
shortened frame fails. No transitive allocator, panic, dynamic library,
global state, vtable, final link or whole-ELF identity claim.
Next distinguish the 40-byte bucket at 0x4efb270 with a different
hash and no global seed load.

## Reproduce

From repository root with cached locked dependencies, x86_64 Linux,
rustc 1.95.0 (59807616e), release ThinLTO, checked overflow, 16 units,
-C save-temps and -Cllvm-args=-inlinehint-threshold=280, Python 3.12
and Capstone 5.0.7. No executable is run. Use a fresh output path.

    D=research/work-items/RE-001-node115-foldhash-growth
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/foldhash-growth-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_register_census_delta.py tests/test_byte_window_overlaps.py tests/test_fde_extents.py tests/test_byte_windows_io.py
    make verify catalogue-check

For initial generation add --write to the census, then --register to
the registration command and regenerate with make catalogue.

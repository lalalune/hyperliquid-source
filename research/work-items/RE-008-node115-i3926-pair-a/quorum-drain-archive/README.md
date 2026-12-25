# RE-008 #3926 · Can the quorum archive supply its own complete drain iterator?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b595ea1d9402f42300c97b1e8660003650c07d63. MIT static replay.
Dependency code remains rust-alloc under its upstream license.

## Reproduce

At repository root on Linux x86-64 with GNU ar, Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e).

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
z=$p/quorum-drain-archive
w=$(bash "$z/build.sh")
python3 "$z/check.py" "$w" > "$w/report"
cmp "$w/report" "$z/trace.log"
"$w/tests" --test-threads=1
(cd "$w/a/new" && sha256sum libvote.rlib lib.rmeta)
```

The sibling cleanup and frame checks run first, including the parent
input hashes. build.sh builds the parent vote probe twice with each
import limit, reusing its local base rlib and joined Rust source. Only
the rebuilt tests execute. No target execution. Two tests pass in
each scratch directory. Each pair has identical archives internally.
Across directories the first comparison failed on the archive hash.
archive-hashes.log preserves both results. The lib.rmeta members differ.
All six object members and the reported comparisons reproduce exactly
across directories. The replay checks archive equality within each pair
and reports object hashes for cross-directory comparison.

## Evidence and comparison

Original ELF VAs. At six codegen units, raising the LLVM import limit
from 60 to 80 changes the called dying_next from 673 to 938 bytes,
with no source edits. The former has an out-of-line deallocating_next
call. The latter supplies the complete 0x2447f90..0x244833a extent
inside the vote archive. This is a sufficient setting, not a recovery
of the original build flags.

Both normal drains in 0x28aa050 and the destructor at 0x246e3a0
still reference that exact compiler symbol. Their bytes and relocation
vectors survive, as do those of 0x2738a80. The first strict comparison
of 0x2387b20 found two local symbol changes at +507 and +522.
The new object references named locations instead of anonymous sections.
The replay checks each location and referenced path including its NUL,
offset, kind and addend. Other references must remain identical.

trace.log preserves the unlinked and placed body. 906/938 raw bytes
agree, 938/938 after eight four-byte PC-relative placements using
destination minus field VA minus four. No masks. Four sized-free
references use 0x64df4a0 and two unwrap references use 0x64df830.
The two location records at 0x642fba8 and 0x642fc20 agree in all
48 bytes including zero pointer fields. RELATIVE records bind both
to the same 96-byte navigate.rs string at 0x43a956, with coordinates
600:48 and 198:39. The two GOT destinations are checked separately
against dynamic relocations. The allocator and panic bodies remain
outside this comparison.

The 80-byte FDE at 0x110d3dc matches with the shared cleanup CIE
distance, PC and LSDA references placed. Its 20-byte table at 0x21b818
matches directly. Swapping locations, substituting the adjacent
same-sized iterator and changing each placed byte individually all
fail equality.

No new denominator, registration or gate. The dependency already
appears as node115-w20-sysroot-mono-2447f90. The new result is its
specific binding in the same Rust build as the consensus caller,
drop, count and borrowed iterator. The original private types and
integrated executable remain open. Next test whether that same archive
can also supply the complete 0x22bdfa0 collector.

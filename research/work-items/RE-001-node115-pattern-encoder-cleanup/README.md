# RE-001 #3929 · Pattern encoder cleanup and error table

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 105f691f6e. What owns the two empty-attribution S3 extents
at 0x4746830 and 0x4747130? All coordinates are ELF VAs.

## Observations and attribution

The [descriptor analysis](../RE-015-node115-phase2-descriptor-emission)
traces a 48-byte log pattern into a vector of 88-byte elements and
a string. At 0x47474c8 in 0x47473c0 the allocation size is 48.
Three 16-byte moves populate the box. The LEA at 0x4747507 materializes
0x6495038 and 0x474751d stores the box and table pointers together.

[pattern.rs](pattern.rs) coerces log4rs 1.3.0 PatternEncoder to dyn
Encode. Its compiler table and the ELF agree on size 48 and alignment
8. The +24 Debug and +32 Encode methods match 0x4739f20 and 0x473a100
over 178 and 109 bytes outside object fields, with matching unwind.
The destructor in the first slot resolves to 0x4746830. The stock
destructor incorporates a loop and misses at 242 vs 151 bytes.

The encoding method calls Chunk::encode at 0x4739920 and its error
path tail-jumps at 0x473a168 to 0x4747350. This calls 0x47472b0,
whose LEA at 0x47472b5 takes 0x6495008. The six-slot anyhow 1.0.86
compiler error table has object_ref, object_boxed and object_downcast
in slots 1 through 3. Those agree with 0x4747120, 0x4747140 and
0x4747160 outside object fields. Slot 5 is no_backtrace, also observed
as a pointer at 0x6495000. The compiler and target bodies agree raw.
A zero-return body alone would leave this attribution ambiguous.
The table's two destructor sizes differ, 101 vs 170 and 72 vs 141.
This identifies roles, leaving exact dependency versions open.

## Implementation and comparison

[extra.rs](extra.rs) extends the MIT [stream entry model](../RE-001-i3906-stream-entry-guard)
with a vector and String. Batch calls the existing outlined slice drop
once on the initialized entries. ManuallyDrop leaves buffer release
to Vec, including the unwind path. The compiler emits both the model
drop and the 164-byte helper reached at 0x474df40. Both match outside
object fields with equal CIE, CFI and LSDA. Only the parent gets new
credit. Its two allocations are freed with capacity times 88 and byte
capacity respectively. Four GOTPCREL fields name _rjem_sdallocx via
0x64df4a0 to 0x635de30. Three PLT32 fields name the loop and two
unwind resumes at 0x63f0a50. Each field is four bytes with addend -4.

| FDE | Owner | Raw | Outside fields |
| --- | --- | --- | --- |
| 0x4746830..0x47468c7 | rust-core layout drop | 125/151 | 123/123 |
| 0x4747130..0x4747133 | vendored-crates anyhow | 3/3 | 3/3 |

[census.json](census.json) retains the bytes, slots, xrefs, controls
and gaps. Both shifted starts and individual one-bit mutations at all
154 byte positions fail comparison or change an operand destination.
The encoder attribution is inferred from the table and callers. The
entry model is a layout witness. Original variant declarations, nested
row cleanup, recursive helper bindings, exact table placement and final
link remain open. No gate change. Next isolate the stock encoder's
slice drop across compilation units.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e). The pre-existing
sv1 lock selects log4rs and tikv-jemallocator. ThinLTO, checked overflow,
16 units and no-op linker for the method probe. One unit, staticlib
object output and checked overflow for the cleanup model. No captured
executable or probe execution.

```bash
p=research/work-items/RE-001-node115-pattern-encoder-cleanup
bash "$p/build.sh" work/encoder-a
bash "$p/build.sh" work/encoder-b
python3 -B "$p/census.py" work/encoder-a work/encoder-b >work/encoder.log
cmp "$p/offline.log" work/encoder.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration append --write to the census invocation and capture
its log. Refresh hashes and use register.py --register before make catalogue.

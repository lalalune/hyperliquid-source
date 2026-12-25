# RE-014 seek-loop length passed to the comparator

Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f4bfcbe6f1bcfef3e8338bc9fd9e690b58962cbd` includes #11182.
The parent README leaves the provider failure path open.
RE-001-hashlinklist-insert-115 documents the standalone decoder.
This check follows its two zero-length outcomes into the seek caller and
tests a nonzero wrapped length through the Python seek loop.

## Observations

Static ELF VAs in `static.log`. File offsets for .text are VA − 0x1000.
The trace checks three .eh_frame records, the provider relocation,
the direct call and selected instruction bytes. See the enclosing packet's
`window-5f09050.objdump.txt` for the surrounding branches.

* The default provider comparison at 0x5f09391 uses the 0x64ed7b0 slot
  for 0x5f05e10. On the inlined path, 0x5f093a8 pre-zeros the dword
  at stack+0x20. 0x5f093b0 reads the first byte unconditionally.
  A high bit sends the pointer, pointer + 5 and output address to
  0x61bd4f0 at 0x5f093c7.
* Each continuation adds seven to ECX. At shift 28, a terminator takes
  0x61bd529, shifts in EDI, ORs R8D and stores four bytes through RDX.
  Only the low four bits of byte five survive. The helper returns
  the next pointer. A fifth continuation instead raises the shift to 35,
  jumps at 0x61bd516 to 0x61bd538 and returns null without storing.
* 0x5f093cc reloads EBP and saves RAX in R12. The qword subtraction
  at 0x5f093dd precedes the current-slice stores at stack+0x10/+0x18.
  Thus `80 80 80 80 10` yields (start + 5, 2^64 − 8) there, while
  `80 80 80 80 80` yields (null, 2^64 − 8). These are static register
  projections only. Empty Python input has no corresponding size check
  before the native load. ValueError for bad input is a model guard.
  No claim about malformed record reachability or subsequent dereferences.

## Comparison

For `89 80 80 80 10`, a dword result of 9 leaves one key byte after the
trailer subtraction. With equal user keys the comparator at 0x5f09431
returns zero under the model's comparison contract. 0x5f09445 compares
the unsigned trailers and 0x5f09449 advances for 4 below 5. Entry 1
with trailer 7 stops. The previous unbounded result 4294967305 caused
the model to compare the trailer as key bytes and stop at entry 0.

`before.log` and `after.log` record this counterexample. The merged model
and this supplemental test revision produced identical after output.
`tests.log` includes all 128 fifth-byte terminators with the low 28 bits
fixed at 9, six rejected Python inputs and the two-entry seek.
No native execution, network, Rust comparison, masks or coverage gate.
The virtual comparator implementation remains outside this check.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10, standard
library only. The historical control uses a temporary directory.

    p=research/work-items/RE-014-memtable-iterator-seek-loop-115/varint32
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -I -B "$p/trace.py" | diff - "$p/static.log"
    python3 -I -B "$p/control.py" | diff - "$p/after.log"
    python3 -I -B tests/test_memtable_iterator_seek_loop_115.py | diff - "$p/replay-17906.log"
    tmp=$(mktemp -d)
    mkdir "$tmp/tools"
    f=tools/memtable_iterator_seek_loop_115.py
    git show "51293fae463407a4a02d9f98c614525d442eb2b0:$f" > "$tmp/$f"
    script="$PWD/$p/control.py"
    (cd "$tmp" && python3 -I -B "$script") | diff - "$p/before.log"

## #17906 replay

The model and test digests changed after the original comparison. At
`b45759d75ed49e3b0ee6e87c25e163cede71ac6c`, replaying the #115 trace
and two-entry counterexample produced the exact bytes of `static.log`
and `after.log`. The [current tests](replay-17906.log) retain every
line in [the original run](tests.log) in order. The four added lines
check input types, the short prefix, rotation and the probe base.

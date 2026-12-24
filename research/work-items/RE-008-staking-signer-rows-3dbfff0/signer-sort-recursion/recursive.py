"""Compare recursion and panic data reached by the signer projection."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-sort-dispatch"))
from check import (child, cmp_slot, compare, copy_slot, dispatch, drift, got,
                   quick, refs, resume, sections, va)

dispatch()
pivot = child(quick, "median3_rec")
scratch = child(quick, "small_sort_general_with_scratch")
assert child(quick, "drift4sort") == drift
assert child(quick, "quicksort9quicksort") == quick
got(0x64df6b8, 0x1680e80)
got(0x64df570, 0x16817e0)
got(0x64dfb58, 0x1686060)

# Resolve PC32 references within the quicksort object's own section namespace.
data = [sym.split("-")[0] for _, kind, sym in refs[quick] if kind == "PC32"]
addresses = [0x7c95f1, 0x64840d0, 0x64840e8]
obj = quick[0]
path = sections[obj, ".rodata.str1.1"]
assert path == va(0x440d59, len(path)) and path.endswith(b"stable/quicksort.rs\0")
print("quicksort source path", hex(0x440d59), path)
for i, (name, addr) in enumerate(zip(data, addresses, strict=True)):
    record = sections[obj, name]
    print(name, hex(addr), record.hex(), va(addr, len(record)).hex())
    assert record == va(addr, len(record))
    if i:
        assert refs[obj, name] == [(0, "64", ".rodata.str1.1")]
        got(addr, 0x440d59)
        assert len(record) == 24 and int.from_bytes(record[8:16],"little") == len(path)-1
    else:
        assert record == b"mid > len"
assert va(addresses[1],24) != va(addresses[2],24)
print("swapped panic locations rejected")
compare(quick, 0x42cbe50, [
    cmp_slot, cmp_slot, (pivot[1], 0x43594f0), cmp_slot, cmp_slot, copy_slot,
    (quick[1], 0x64ea318), cmp_slot, copy_slot, (drift[1], 0x3e8e7a0),
    (scratch[1], 0x4381c00), (data[0], addresses[0]), (data[1], addresses[1]),
    ("panic_fmt", 0x64df6b8), (data[2], addresses[2]), ("slice_index_fail", 0x64df570)])
compare(pivot, 0x43594f0, [(pivot[1], 0x43594f0)]*3 + [cmp_slot]*2)
compare(scratch, 0x4381c00, [cmp_slot]*5 + [
    ("panic_on_ord_violation", 0x64dfb58), copy_slot, resume])

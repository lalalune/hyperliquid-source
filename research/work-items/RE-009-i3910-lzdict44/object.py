"""Check the very same LZ4 object linked into the synthetic native probe."""
from pathlib import Path
import json
import struct
import sys

from verify import LINK, TARGET, digest, linked, require, u

e = u.load_target()
require(u.SHA256 == TARGET, "target")
linked(e)
records = json.loads((LINK/"linked-comparison.json").read_bytes())
table = {r["start"]:r for r in records["records"]}
compiled = Path(sys.argv[1]).read_bytes()
obj = u.Object(compiled)
print("lz4.o", digest(compiled))
total = fields = 0
for a, name in ((0x62ed7f0,"LZ4_setStreamDecode"),
                (0x62ed820,"LZ4_decompress_safe_continue"),
                (0x62ec780,"LZ4_decompress_safe_forceExtDict")):
    [(sym, info, section, start, size)] = [x for x in obj.syms if obj.text(x[0]) == name]
    raw = obj.section(section)
    require(obj.section_name(section) == ".text."+name and info & 15 == 2 and start == 0 and
            len(raw) == size and e.fdes[a]["end"] == a+size, "whole function")
    expected = e.body(a, size)
    if a == 0x62ed7f0:
        refs = []
    else:
        row = table[a]
        require(digest(raw) == row["unlinked_sha256"], "compiler digest")
        [build] = row["builds"]
        require(build["symbol"] == name, "symbol")
        refs = build["fields"]
    fixed = bytearray(raw)
    require(len(obj.relocations(section)) == len(refs), "relocation count")
    for k, kind, ext, dest, add in refs:
        typ, sym, addend = obj.relocations(section)[k]
        label, _, target, off, _ = obj.syms[sym]
        require((kind, add) == (typ, addend) and kind in (2,4) and off == 0 and
                (obj.text(label) or obj.section_name(target)) == ext and
                fixed[k:k+4] == bytes(4), "symbol and addend")
        struct.pack_into("<i", fixed, k, dest+add-a-k)
    require(fixed == expected, name)
    for k, kind, ext, dest, add in refs:
        shifted = bytearray(fixed)
        struct.pack_into("<i", shifted, k, dest+1+add-a-k)
        require(shifted != expected, "shifted destination")
    print(name, hex(a), size, "fixups", len(refs), "input", digest(raw), "placed", digest(fixed))
    fields += len(refs)
    total += size
require((total, fields) == (8754, 28), "extent")
print("PASS", total, "raw bytes, zero masks,", fields, "shifted destinations rejected")

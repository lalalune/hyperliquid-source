"""Inspect an interval between the compiler's source locations and the Debug pair, without the target."""
from pathlib import Path
import gzip
import json
import struct
import sys

wi = Path(sys.argv[1]).resolve() / "research/work-items"
sys.path[:0] = [str(wi / "RE-009-i3910-storage-reference-check"), str(wi / "RE-009-i3910-marker-reference")]
import verify, refs, linked

def capture(directory):
    report = json.loads(gzip.decompress((directory / "measurement.json.gz").read_bytes()))
    link = linked.Link(directory / "linked.elf")
    assert linked.digest(link.img.data) == report["image_sha256"]
    hub = report["proof"]["0x1692ca0"]
    edges = {edge["offset"]: int(edge["to"], 16) for edge in hub["edges"] if edge["to"].startswith("0x")}
    start = edges[0x24a]
    end = edges[0x243]
    assert edges[0x26f] == end
    assert [edges[n] for n in (0x24a,0x2cf,0x276)] == [start,start+24,start+48]
    gap = start + 72
    assert end-gap == 88
    raw = link.read(gap, end-gap)
    methods = []
    for delta in [24,32]:
        p = link.addr[gap+delta]
        assert link.section(p)==".text"
        methods.append([hex(p), sorted(refs.plain(n) for n in link.syms[p])])
    callers = []
    for delta in [40,64]:
        pointer = link.addr[gap+delta]
        length, line, col = struct.unpack_from("<QII", raw, delta+8)
        callers.append([link.read(pointer,length).decode(),line,col])
    return dict(first=hex(start), pair=hex(end), bytes=raw.hex(), methods=methods, callers=callers)

print(json.dumps({name:capture(Path(name)) for name in sys.argv[2:]},indent=2, sort_keys=True))

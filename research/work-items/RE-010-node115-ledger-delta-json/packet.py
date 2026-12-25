"""The shared packet tool (RE-002-node115-deque-pair-vec-collect/tools/packet.py) with jump tables and Locations resolved.

Same arguments. The shared linker leaves a relocated 32-bit table unverified. Here each cell of the compiled table
(R_X86_64_PC32 against a code section, S + A - P) is solved for the section address with the node's word; every cell must
give the same address, and the compiled function must equal the node function there outside its own relocation fields.
A panic Location of a dependency holds the build path. It counts as equal when line, column, crate and the file below the
crate directory agree; the detail says that the path prefix differs.
"""
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-deque-pair-vec-collect/tools"))
import packet
import relnode

plain = relnode.Linker.data
plain_registry = packet.load_registry


def location(path, line, column):
    m = re.fullmatch(rb".*/([^/]+?)(?:-\d+\.\d+\.\d+[^/]*)?/(src/[^\0]+\.rs)", path)
    return m and "%s/%s:%d:%d" % (m[1].decode(), m[2].decode(), line, column)


def data(self, ob, sx, val, size, dest, depth):
    raw = b"" if ob.sh[sx][1] == 8 else ob.sec(sx)
    end = min(val + size, len(raw)) if size else len(raw)
    cells = [r for r in ob.rel.get(sx, []) if val <= r[0] < end]
    if end - val == 24 and len(cells) == 1 and cells[0][:2] == (val, 1) and self.n.at(dest, 24) and dest in self.n.ptr:
        (n, line, column), theirs = struct.unpack("<QII", raw[val + 8:end]), struct.unpack("<QII", self.n.at(dest + 8, 16))
        text = ob.sym[cells[0][2]]
        if 0 < text[2] < len(ob.sh) and n < 4096 and theirs[0] < 4096:
            ours = location(ob.sec(text[2])[text[3] + cells[0][3]:][:n], line, column)
            if ours and ours == location(self.n.at(self.n.ptr[dest], theirs[0]) or b"", *theirs[1:]):
                return "equal", "panic Location %s; the build path prefix differs" % ours
    if not cells or any(t != 2 or not ob.code(ob.sym[s][2]) for _, t, s, _ in cells):
        return plain(self, ob, sx, val, size, dest, depth)
    if [r[0] for r in cells] != list(range(val, end, 4)):
        return "unverified", "table with gaps"
    words = self.n.at(dest, end - val)
    if words is None:
        return "differs", "table outside section"
    homes = {(ob.sym[s][2], dest + o - val + w - ob.sym[s][3] - a)
             for (o, _, s, a), (w,) in zip(cells, struct.iter_unpack("<i", words))}
    if len(homes) != 1:
        return "differs", "table cells disagree on the function address"
    section, start = homes.pop()
    for k, _, body, rels in ob.funcs():
        if ob.sym[k][2] == section and ob.sym[k][3] == 0:
            rows, why = self.fields(body, rels, start)
            if rows is not None and self.n.fde.get(start) == start + len(body):
                return "equal", "jump table, %d cells into the function at %#x" % (len(cells), start)
            return "differs", "table function: " + str(why)
    return "unverified", "table section without a function"


def registered(root):
    """The registry for --check. RE-010-i3919-gas-auction-entry registers 0x53d4870 too, and the merge kept its row. A record
    without a window of its own is read through the one window that covers it, which must have the same extent and target body."""
    reg = plain_registry(root)
    ids = {w["id"] for w in reg["windows"]}; found = []
    for r in json.loads((Path(__file__).parent / "records.json").read_text())["records"]:
        if r["id"] in ids:
            continue
        hits = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] < r["end"] and r["start"] < w["end"]]
        packet.need(len(hits) == 1, "%s is covered by %d windows" % (r["id"], len(hits)))
        found.append(dict(hits[0], id=r["id"]))  # packet.check compares extent, target body and owner
    return dict(reg, windows=reg["windows"] + found)


if __name__ == "__main__":
    relnode.Linker.data = data
    if "--check" in sys.argv:
        packet.load_registry = registered
    packet.main()

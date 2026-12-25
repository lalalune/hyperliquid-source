"""Compute all destinations and unwind bytes before opening any prior or target writer."""
from pathlib import Path
import struct
import sys

from common40 import ARCHIVE, ENTRIES, SHA, View, digest, encode, inputs, refs, require, same
import json40
import rmp40


def metadata(v, rows, fill):
    starts = sorted(v.extents)
    hdr = v.secs[".eh_frame_hdr"]["address"]
    base = v.secs[".eh_frame"]["address"]

    def read(p, n, name=".eh_frame"):
        require(v.in_section(p, n, name), "frame extent")
        index = v.pos(p, name)
        return v.data[index:index+n]

    def hide(p, n, name=".eh_frame"):
        require(v.in_section(p, n, name), "record extent")
        idx = v.pos(p, name)
        v.data[idx:idx+n] = bytes([fill])*n

    same(bytes(read(hdr, 12, ".eh_frame_hdr")), b"\x01\x1b\x03\x3b"+struct.pack("<iI", base-hdr-4, len(starts)))
    result = {}
    for a, model in rows.items():
        rank = starts.index(a)
        prev, nxt = (v.outside[starts[rank+j]] for j in (-1, 1))
        p = prev["fde"]
        end = p+4+struct.unpack("<I", read(p, 4))[0]
        cie = prev["cie"]
        same(cie, nxt["cie"])
        fr = model["frame"]
        same(fr["range"], model["size"])
        require(fr["lsda"] is fr["personality"] is None, "unexpected exception record")
        data = bytearray.fromhex(model["fde"])
        same(len(data), nxt["fde"]-end, "neighbor gap")
        same(data[8:16], struct.pack("<II", 0, model["size"]))
        same(data[16:], bytes.fromhex(fr["cfa"]))
        same(struct.unpack_from("<I", data)[0]+4, len(data))
        header = hdr+12+rank*8
        for i, r in [(-1, prev), (1, nxt)]:
            same(read(header+i*8, 8, ".eh_frame_hdr"), struct.pack("<ii", r["start"]-hdr, r["fde"]-hdr))
        hide(header, 8, ".eh_frame_hdr")
        hide(end, len(data))
        hide(cie, len(bytes.fromhex(fr["cie"])))
        struct.pack_into("<Ii", data, 4, end+4-cie, a-(end+8))
        result[hex(a)] = dict(fde=hex(end), fde_bytes=data.hex(), cie=hex(cie), cie_bytes=fr["cie"],
                              header=hex(header), index=rank, header_bytes=struct.pack("<ii", a-hdr, end-hdr).hex(),
                              prev=hex(prev["start"]), next=hex(nxt["start"]))
    return result


def link(a, r, predictions):
    b = bytearray.fromhex(r["body"])
    details = []
    require(len(predictions) == len(r["fields"]) and predictions, "relocation coverage")
    for (o, s, role), f in zip(predictions, r["fields"], strict=True):
        same(o, f["offset"])
        require(f["kind"] in (2, 4, 9) and f["addend"] == -4 and not f["delta"], "relocation")
        same(b[o:o+4], bytes(4), "nonzero relocation")
        field = struct.pack("<i", s+f["addend"]-(a+o))
        b[o:o+4] = field
        details.append(dict(offset=o, kind=f["kind"], address=hex(s), role=role, value=field.hex()))
    return bytes(b), details


def solve(view, forms, peers, frames):
    assignments, json_trace = json40.predict(view, forms, peers)
    assignments[ARCHIVE], rmp_trace = rmp40.predict(view, forms[ARCHIVE], peers)
    result, placed = [], bytearray()
    for a, r in forms.items():
        b, fields = link(a, r, assignments[a])
        result.append(dict(start=hex(a), size=len(b), source_offset=len(placed), fields=fields,
                           sha256=digest(b), unplaced_sha256=r["sha256"]))
        placed.extend(b)
    return bytes(placed), dict(node=SHA, json=json_trace, rmp=rmp_trace, frames=frames, windows=result)


def predict(target, fill):
    forms, peers = inputs()
    v = View(target, forms, fill)
    frames = metadata(v, forms, fill)
    return solve(v, forms, peers, frames)


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=False)
    b, prediction = predict(refs.Target(), 0xcc)
    (out/"placed.bin").write_bytes(b)
    (out/"prediction.json").write_bytes(encode(prediction))
    for r in prediction["windows"]:
        print(r["start"], r["size"], len(r["fields"]), r["sha256"])
    print("blind placement", len(b), digest(b))

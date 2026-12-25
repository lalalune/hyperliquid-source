"""Static replay for the second linked layout. MIT."""
import json
import struct
import sys
from pathlib import Path

from extend import base, images, require, stack, v
from scan import window, refs, free, panic, resume, worker, registry

NEW = "864d4ea4ffc1f5355f9f4d1236d1d5e7f61c22a60d392ef4c577cf17a2d21c69"


def location(im, p, suffix, expected):
    size, line, col = struct.unpack("<QII", im.read(".data.rel.ro", p+8, 16))
    name = im.read(".rodata", im.dynamic[p], size)
    require(name.endswith(suffix) and (line, col) == expected, "location")
    return [size, v.digest(name), line, col]


def run():
    ctx = images()
    s, t, names, imports = ctx
    old = json.loads((base/"linked-fold/result.json").read_text())
    ext = json.loads((base/"linked-extension/result.json").read_text())
    require(v.digest(s.img) == NEW and old["elf"] == ext["elf"] != NEW, "layout digest")
    prior = old["rows"] | ext["rows"]
    msg = 0x113d3
    require(s.read(".rodata", msg, 9) == t.read(".rodata", 0x7a160f, 9) == b"mid > len", "split")
    split = [location(im, p, b"/src/slice/mod.rs", (843, 40))
             for im, p in [(s, 0xd03a8), (t, 0x646f030)]]
    overflow = [location(im, p, b"/iter/traits/accum.rs", (204, 1))
                for im, p in [(s, 0xd0480), (t, 0x647a740)]]
    require(overflow[0] == overflow[1] and split[1] == old["split_paths"][1], "diagnostics")
    fold = refs(base, 0x3914420, [("scan8deficits", None), ("grow_one", 0x43bc3d0), free, free,
        ("ListVecFolder", None), panic, ("ListVecFolder", None), resume])
    bridge = refs(base, 0x3ebf2d0, [("fold_with", None), ("complete", None), worker, registry,
        ("in_worker", None), free, ("message", msg), ("location", 0xd03a8), ("panic_fmt", 0x1680e80)])
    err = ("handle_error", 0x141e264)
    drops = [(o, 9, 0x64df4a0, *free) for o in (32, 118)]
    rows = dict(fold=window(ctx, 0x44070, 0x3914420, "fold_with", fold),
                bridge=window(ctx, 0x439b0, 0x3ebf2d0, "helper", bridge),
                list=window(ctx, 0x43e90, 0x45921c0, "LinkedList", [(30, 9, 0x64df4a0, *free)]),
                vec=window(ctx, 0x44be0, 0x3d85e60, "drop_in_place", drops),
                reserve=window(ctx, 0x43420, 0x43bd910, "do_reserve_and_handle", [
                    (19, 9, 0x64df498, *err), (96, 4, 0x43bd550, "finish_grow", None),
                    (138, 9, 0x64df498, *err)]))
    for a, b in [(0x43c80, 0x36d2c20), (0x43fe0, 0x38eeba0)]:
        rows[hex(b)] = window(ctx, a, b, "ListVecFolder", drops)
    require(rows["bridge"]["edges"][4][1] == "0x42cc0", "worker placement")

    # Raw caller is unchanged. Re-resolve every source edge before accepting that observation.
    ref = prior["extend"]
    a, b = 0x44c70, 0x3d9bdf0
    f, g = s.frames[a], t.frames[b]
    require(f["end"]-a == g["end"]-b == 862, "caller bounds")
    raw, target = s.read(".text", a, 862), t.read(".text", b, 862)
    require(raw.hex() == ref["code"]["source"] and target.hex() == ref["code"]["target"], "caller")
    placed = bytearray(raw)
    edges = []
    for off, prev, dest, label, expected in ref["edges"]:
        p = a+off+4+struct.unpack_from("<i", raw, off)[0]
        slot = int(dest, 16)
        if label == "memcpy":
            require(imports[p] == (6, label), "copy")
        elif label == "_Unwind_Resume":
            stub = s.read(".plt", p, 6)
            require(stub[:2] == b"\xff\x25" and imports[p+6+struct.unpack_from("<i", stub, 2)[0]]
                    == (7, label), "resume")
        elif label == "location":
            require(p == 0xd0480, "overflow")
        else:
            if expected is not None:
                require(t.dynamic[slot] == expected, "target slot")
                p = s.dynamic[p]
            require(any(x == p and label in n for n, x in names.items()), label)
        require(p == int(prev, 16)+256, "caller dependency")
        edges.append([off, hex(p), dest, label, expected])
        struct.pack_into("<i", placed, off, slot-b-off-4)
    require(placed.hex() == ref["code"]["placed"] and stack(raw) == stack(target), "placed caller")
    diff = [i for i in range(len(placed)) if placed[i] != target[i]]
    require(diff == [89, 94, 148, 150] and stack(target) == [16, 48, "r15"], "residual")
    for i in diff:
        require(stack(v.flip(raw, i)) != stack(target), "stack mutation")
    for off, _, dest, _, _ in edges:
        require(b+off+4+struct.unpack_from("<i", target, off)[0] == int(dest, 16), "edge")
        bad = placed.copy()
        struct.pack_into("<i", bad, off, int(dest, 16)+1-b-off-4)
        require([i for i in range(len(bad)) if bad[i] != target[i]] != diff, "redirect")
    for key, section, size in [("fde", ".eh_frame", 156), ("lsda", ".gcc_except_table", 56)]:
        for im, frame, side in [(s, f, "source"), (t, g, "target")]:
            require(im.read(section, frame[key], size).hex() == ref[key][side], key)
    symbol, = [n for n, x in names.items() if x == a and "ParallelExtend" in n]
    rows["extend"] = dict(source=f, target=g, symbol=symbol, edges=edges, code=ref["code"])
    changes = {}
    for key, row in rows.items():
        before = prior[key]
        require(row["source"]["start"] == before["source"]["start"]+256, "layout")
        require(row["code"]["placed"] == before["code"]["placed"], "placement")
        x, y = [bytes.fromhex(r["code"]["source"]) for r in (before, row)]
        changes[key] = [i for i, (u, w) in enumerate(zip(x, y, strict=True)) if u != w]
        require(changes[key] == ([391, 392, 692] if key == "bridge" else []), "raw delta")
    return dict(elf=NEW, previous=old["elf"], target=v.SHA, rows=rows, changes=changes,
                split=split, overflow=overflow)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))

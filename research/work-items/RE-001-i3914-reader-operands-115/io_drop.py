"""RE-001 #3914. Compare both compiled IO error conventions along the reader cleanup paths."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE / "calls.py"))
V, uc, require = C["V"], C["uc"], C["require"]
BUILD = "global-votes"
VALUE, POINTER = 206, 209


def groups():
    picked = {}
    with (HERE / "calls.tsv").open() as table:
        for edge in csv.DictReader(table, delimiter="\t"):
            n = int(edge["object_bytes"])
            if n in (56, 68):
                edges = picked.setdefault(int(edge["reader"], 16), {})
                edges[int(edge["offset"])] = n
    rows = [r for r in V["source"]() if r["start"] in picked]
    require(len(picked) == len(rows) == 27 and all(r["build"] == BUILD for r in rows), "reader set")
    for edges in picked.values():
        require(sorted(edges.values()) == [56, 68, 68, 68], "cleanup set")
    return [(r, picked[r["start"]]) for r in rows]


def follow(defs, pos, off, kind):
    o, s, b, _ = pos
    k, idx, delta = o.relocations(s)[b+off]
    require((k, delta) == (kind, -4), "branch field")
    return defs.resolve(o, idx)


def table(pos):
    o, sec, start, n = pos
    kind, idx, add = o.relocations(sec)[start+n-44]
    _, _, ts, base, _ = o.syms[idx]
    require(kind == 2 and base+add+4 == 0 and o.section(ts) == bytes(28), "dispatch table")
    rel = o.relocations(ts)
    require(set(rel) == set(range(0, 28, 4)), "dispatch relocations")
    cells = []
    for at, (kind, idx, add) in sorted(rel.items()):
        _, _, s, b, _ = o.syms[idx]
        require(kind == 2 and s == sec, "dispatch destination")
        cells.append(b+add-at-start)
    return cells


def chain(defs, reader, edges):
    # Require the three Result drops to name one definition, and its
    # success branch to name the same cleanup the reader uses directly.
    paths, common, success = {}, None, None
    for off, n in edges.items():
        _, drop = follow(defs, reader, off, 4)
        require(drop[-1] == n, "cleanup length")
        if n == 68:
            name, child = follow(defs, drop, 7, 4)
            require("RawSignatureTracker" in name and child is not None, "success type")
            require(success is None or success == child, "success definition")
            success = child
        name, io = follow(defs, drop, n-26, 4)
        require("io..error..Error" in name and io[-1] in (VALUE, POINTER), "IO destructor")
        require(common is None or common == io, "IO definition")
        common = io
        require(follow(defs, drop, n-5, 9) == ("_rjem_sdallocx", None), "buffer release")
        require(paths.setdefault(n, drop) == drop, "cleanup definition")
    result = {}
    for n, pos in paths.items():
        result[str(n)] = dict(body=C["helper"](*pos), table=table(pos))
    body = C["helper"](*common)
    for off, kind, _ in body["fields"]:
        expected = {9: "_rjem_sdallocx", 4: "_Unwind_Resume"}[kind]
        require(follow(defs, common, off, kind) == (expected, None), "IO import")
    result["io"] = body
    o, s, start, size = reader
    result["success"] = sorted(at-start for at, (kind, _, add) in o.relocations(s).items()
                               if start <= at < start+size and kind == 4 and add == -4
                               and follow(defs, reader, at-start, 4)[1] == success)
    require(result["success"], "direct success use")
    return result


def capture(directory):
    rows = [r for r in V["source"]() if r["build"] == BUILD]
    compiled = V["capture"](directory, rows, (BUILD,))["functions"]
    funcs = json.loads(C["READERS"].read_bytes())["functions"]
    require(json.loads(json.dumps(compiled)) == {k: f for k, f in funcs.items() if f["build"] == BUILD},
            "changed reader")
    defs = C["Definitions"](directory, BUILD)
    out, seen = {}, set()
    for r, edges in groups():
        key = r["compiled_body_sha256"]
        if key in seen:
            continue
        seen.add(key)
        f = funcs[key]
        code = bytes.fromhex(f["code"])
        copies = []
        for o, s, b in defs.readers[f["symbol"], len(code)]:
            if o.body(s, b, len(code))[0] == code:
                copies.append(chain(defs, (o, s, b, len(code)), edges))
        for result in copies:
            offsets = result.pop("success")
            require(out.setdefault("success", {}).setdefault(key, offsets) == offsets, "success offsets")
            require(out.setdefault("chain", result) == result, "different cleanup chain")
    require(len(seen) == len(out["success"]) == 6, "compiled tracker readers")
    return out


def branch(image, va, offset):
    return va+offset+4+struct.unpack("<i", image.read(va+offset, 4))[0]


def dispatch(image, va, n, cells):
    base = branch(image, va, n-44)
    actual = [base+cell-va for cell in struct.unpack("<7i", image.read(base, 28))]
    require(actual == cells == [n-31]*2 + [n-1]*3 + [n-22]*2, "dispatch cells")
    return base


def binding(image, slot):
    require(slot == 0x64df4a0 and image.got[slot] == 0x635de30, "size-aware release")


def replay(data, target, image):
    counts, handlers, children = Counter(), {}, {}
    print("node #115", uc.SHA256)
    print("reader error_drop result_drop success_drop io_drop io_bytes")
    for r, edges in groups():
        va, key = r["start"], r["compiled_body_sha256"]
        drops = {off: branch(image, va, off) for off in edges}
        ios = {branch(image, addr, edges[off]-26) for off, addr in drops.items()}
        io, = ios
        length = target.fdes[io]["end"]-io
        require(length in (VALUE, POINTER), "IO extent")
        winning = data[str(length)]
        control = data[str(VALUE + POINTER - length)]
        for off, n in edges.items():
            addr = drops[off]
            require(image.read(va+off-1, 1) == b"\xe8", "cleanup call")
            ok = winning["chain"][str(n)]
            other = control["chain"][str(n)]
            require(C["compare"](target, addr, ok["body"]) == ("match", []), "cleanup code")
            require(C["compare"](target, addr, other["body"]) == ("body", [n-30, n-29]), "opposite ABI")
            base = dispatch(image, addr, n, ok["table"])
            binding(image, branch(image, addr, n-5))
            handlers[addr] = (base, n)
            if n == 68:
                success = branch(image, addr, 7)
                offsets = winning["success"][key]
                require(success in target.fdes and offsets == control["success"][key]
                        and len(set(offsets)) == 3 and all(0 < x <= r["end"]-va-4
                        and image.read(va+x-1, 1) == b"\xe8" and branch(image, va, x) == success
                        for x in offsets), "success destination")
            counts[length] += 1
        inner = winning["chain"]["io"]
        require(C["compare"](target, io, inner) == ("match", []), "IO code")
        for offset, kind, _ in inner["fields"]:
            dest = branch(image, io, offset)
            if kind == 9:
                binding(image, dest)
            else:
                require(kind == 4 and image.plt[dest] == "import:_Unwind_Resume", "unwind import")
        children[io] = length
        error, = {drops[x] for x in edges if edges[x] == 56}
        result, = {drops[x] for x in edges if edges[x] == 68}
        print(hex(va), hex(error), hex(result), hex(success), hex(io), length)
    require(counts == {206: 72, 209: 36} and len(handlers) == 30
            and len({base for base, n in handlers.values()}) == 30 and len(children) == 3, "totals")
    print(len(handlers), "handlers", len({base for base, n in handlers.values()}), "tables",
          len(children), "IO destructors", sum(n for _, n in handlers.values())+sum(children.values()), "bytes")
    print(counts[206], "value edges", counts[209], "pointer edges", sum(counts.values()), "opposite forms rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--value", type=Path)
    parser.add_argument("--pointer", type=Path)
    args = parser.parse_args()
    data = json.loads((HERE / "io.json").read_bytes())
    for directory, length in ((args.value, VALUE), (args.pointer, POINTER)):
        if directory:
            require(capture(directory) == data[str(length)], "fresh cleanup chain")
    replay(data, uc.load_target(), V["R"]["E"].Image())

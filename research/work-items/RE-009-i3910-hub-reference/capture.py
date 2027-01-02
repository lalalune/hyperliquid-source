"""Compare three real links with #115. All ELF inputs are opened as data."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-009-i3910-storage-reference-check"
MARKER = HERE.parent / "RE-009-i3910-marker-reference"
sys.path[:0] = [str(OLD), str(MARKER)]
import verify
from linked import Link, frame

refs = verify.refs
uc, require = refs.uc, refs.require
PCS = {"evm-hub": [0x38b3ad0], "evm-open": [0x44699c0, 0x4524660], "core-hub": [0x4e33ef0]}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def objects(binary):
    deps = binary.parent / "deps"
    files = sorted(deps.glob(binary.name.replace("-", "_") + "-*"))
    exe, = (p for p in files if p.samefile(binary))
    paths = []
    for f in sorted(deps.glob(exe.name + ".*.rcgu.o")):
        with f.open("rb") as fp:
            if fp.read(4) == b"\x7fELF" and "no-opt" not in f.name:
                paths.append(f)
    require(paths, "post-ThinLTO objects missing")
    return paths


def references(target, library, binary, files, starts):
    with tempfile.TemporaryDirectory() as tmp:
        for f in files:
            (Path(tmp) / f.name).symlink_to(f.resolve())
        rows = refs.windows(tmp, target, starts, library)
    for row in rows:
        row.pop("body", None)  # The old checker's operand overlay is never an input here.
        verify.check(target, row)
        row["harness"] = "hub-reference-" + binary.name
    require(sorted(int(r["start"], 16) for r in rows) == starts, "missing or duplicate body")
    return sorted(rows, key=lambda r: int(r["start"], 16))



# Save the linked helpers which had different code in the original audit.
QUESTION = {0x38b3ad0: (162, 282, 1011, 1120), 0x4524660: (547,),
            0x4e33ef0: (238, 302, 898)}


def evidence(elf, info, field):
    ref = field["compiled"]
    pc, n = int(info["to"], 16), ref["size"]
    require(elf.img.fdes[pc]["end"] == pc+n, "queried callee extent")
    raw = elf.img.body(pc, n)
    mask = [(p, 4) for p in ref["fields"]]
    require(sha(refs.raw_equal.closure.masked(raw, mask)) == ref["sha256"], "child identity")
    return raw.hex()


def writer(elf, engine, obj, sec, off, f, edge):
    """Check all four method pointers and the capacity helper shared by both writers."""
    _, ix, add = obj.relocations(sec)[off+f["offset"]]
    _, table, part, base, _, _ = engine.symbol(obj, ix)
    offset = base+add+4
    methods = []
    for pos, ptr in edge["pointers"]:
        k, idx, extra = table.relocations(part)[offset+pos]
        require(k == 1, "absolute vtable entry")
        delta, ref = refs.compiled(engine, table, idx, extra-4, None)
        require(delta == 0 and "function" in ref, "writer identity")
        pc = int(ptr, 16)
        require(ref["function"] in {refs.plain(a) for a in elf.syms[pc]}, "vtable method name")
        raw = evidence(elf, {"to": ptr}, {"compiled": ref})
        item = dict(position=pos, to=ptr, compiled=ref, linked=raw)
        if pos in (24, 32):
            _, holder, s, value, _, _ = engine.symbol(table, idx)
            calls = []
            for at, (kind, j, a) in sorted(holder.relocations(s).items()):
                site = at-value-extra
                if site not in ref["fields"]:
                    continue
                d, child = refs.compiled(engine, holder, j, a, None)
                if "do_reserve_and_handle" not in child.get("function", ""):
                    continue
                field = dict(compiled=child, delta=d, offset=site, kind=kind)
                found = elf.field(pc, bytes.fromhex(raw), field)
                calls.append(dict(offset=site, to=found["to"], compiled=child,
                                  linked=evidence(elf, found, field)))
            item["reserve"] = calls
        methods.append(item)
    require([e["position"] for e in methods] == [0, 24, 32, 40], "method offsets")
    return methods


def linked(target, binary, files, rows, library):
    elf = Link(binary)

    class Symbols:
        symbol = refs.placer.Placer.symbol

    engine = Symbols()
    engine.build = refs.placer.Build([f.read_bytes() for f in files], library)
    names = {(r["symbol"], r["bytes"]): r for r in rows}
    rela = {a: (i & 0xffffffff, add) for a, i, add in elf.rela(".rela.text")}
    require(rela, "retain linked RELA")
    result = []
    for path in files:
        obj = uc.Object(path.read_bytes())
        for syms, sec, off, n in obj.functions():
            name = sorted(syms)[0]
            row = names.get((refs.plain(name), n))
            if not row or name not in elf.img.symbols:
                continue
            start, va = int(row["start"], 16), elf.img.symbols[name]
            raw, mask = obj.body(sec, off, n)
            live = elf.img.body(va, n)
            require(elf.img.fdes[va]["end"] == va+n, "linked FDE extent")
            require(mask == tuple((f["offset"], 4) for f in row["fields"]), "compiler RELA")
            require(sha(raw) == row["sha256"] and uc.same_code(raw, mask, live), "linked body")
            require(uc.same_code(raw, mask, target.elf.body(start, n)), "node body")
            edges = []
            for f in row["fields"]:
                pos, kind = f["offset"], f["kind"]
                k, _, add = obj.relocations(sec)[off+pos]
                require(k == kind == rela[va+pos][0] and raw[pos:pos+4] == bytes(4),
                        "operand kind and placeholder")
                edge = elf.field(va, live, f)
                edge.update(addend=add, kind=k, retained_addend=rela[va+pos][1])
                if "cell" in f["compiled"]:
                    dst = int(edge["to"], 16)
                    aliases = {refs.plain(s) for s in elf.syms.get(dst, ())}
                    require(f["compiled"]["cell"] in aliases, "writable symbol")
                    edge["cell"] = f["compiled"]["cell"]
                if pos in QUESTION.get(start, ()):
                    edge["callee"] = evidence(elf, edge, f)
                if (start, pos) in ((0x38b3ad0, 107), (0x44699c0, 71)):
                    edge["writer"] = writer(elf, engine, obj, sec, off, f, edge)
                edges.append(edge)
            source_frame = obj.frame(sec, off)
            require(not uc.differences(source_frame, elf.img.frame(va)), "link unwind")
            result.append(dict(start=hex(start), symbol=name, size=n, object=raw.hex(),
                               linked=live.hex(), source=hex(va), fields=edges,
                               frame=frame(source_frame), node_frame=uc.cause(
                                   source_frame, target.elf.frame(start))))
    require(len(result) == len(rows), "linked source count")
    return sorted(result, key=lambda item: int(item["start"], 16))


def capture(release, dest, case, builds):
    target, lib = refs.Target(), refs.placer.library()
    output = []
    for build in builds:
        binary = release / build
        files = objects(binary)
        rows = references(target, lib, binary, files, PCS[build])
        data = linked(target, binary, files, rows, lib)
        print(case, build, "link SHA-256", sha(binary.read_bytes()), len(files), "objects")
        print(verify.summary(rows))
        for row in rows:
            missed = [f["offset"] for f in row["fields"] if f["class"] not in refs.SAME + ("cell",)]
            print(row["start"], "differences", missed)
        output.append(dict(build=build, rows=rows, definitions=data))
    output.sort(key=lambda v: v["build"])
    blob = (json.dumps(output, sort_keys=True, indent=2)+"\n").encode()
    dest.write_bytes(blob)
    print(sha(blob), dest.name)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("release", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("case")
    p.add_argument("builds", nargs="*")
    args = p.parse_args()
    capture(args.release.resolve(), args.output, args.case, args.builds or list(PCS))


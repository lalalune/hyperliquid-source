"""Capture authentic compiler and linker bytes. Classification is a separate, unblinded check."""
from collections import Counter
from pathlib import Path
import re
import sys

from model38 import ENTRY, HERE, LENGTH, SHA, digest, encode, load, refs, require
from capture import Executable, load_objects
from replay import check_link, score, verify


def frame_dict(f):
    return {k: f[k].hex() if isinstance(f[k], bytes) else f[k]
            for k in ("range", "personality", "cie", "cfa", "lsda", "sites", "types", "filters")}


def function(inputs, accept):
    matches = []
    for path, (obj, sha) in inputs.items():
        for names, sec, begin, n in obj.functions():
            if n != accept or not any("Deserializer" in x and "any_inner" in x for x in names):
                continue
            code, masks = obj.body(sec, begin, n)
            fields = [[o-begin, kind, addend] for o, (kind, _, addend) in sorted(obj.relocations(sec).items())
                      if begin <= o < begin+n]
            require(list(masks) == [(o, 4) for o, _, _ in fields], "object mask inventory")
            frame = obj.frame(sec, begin)
            frame_section, pc, end, _, _ = obj._sites[sec, begin]
            table, off = obj.place(obj.relocations(frame_section)[pc+17])
            require(off == 0 and frame["lsda"] == obj.section(table)[:len(frame["lsda"])], "LSDA section")
            matches.append(dict(file=path, object_sha256=sha, symbol=names[0],
                                bytes=n, body=code.hex(), sha256=digest(code), relocs=fields,
                                fde=obj.section(frame_section)[pc:end].hex(), frame=frame_dict(frame),
                                exception_section=obj.section(table).hex()))
    only, = matches
    return only


class Symbols:
    """Only ET_REL objects. No target, VM or target data flow into this projection."""
    symbol = refs.deep.Placer.symbol

    def __init__(self, folder):
        self.build = refs.placer.Build([p.read_bytes() for p in sorted(folder.glob("*.o"))])


def trim_location(c):
    if "location" in c:
        loc = c["location"]
        loc[0] = re.sub(r".*/vendor/", "./vendor/", loc[0])


def detach(folder):
    engine = Symbols(folder)
    hits = []
    for obj in engine.build.objects:
        for names, sec, off, n in obj.functions():
            if n != LENGTH or not any("Deserializer" in x and "any_inner" in x for x in names):
                continue
            body, masks = obj.body(sec, off, n)
            fields = []
            for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                if off <= at < off+n:
                    delta, c = refs.compiled(engine, obj, idx, add, (obj, sec, off, 0))
                    trim_location(c)
                    fields.append(dict(offset=at-off, kind=kind, delta=delta, addend=add, compiled=c))
            require(list(masks) == [(f["offset"], 4) for f in fields], "detached inventory")
            hits.append(dict(body=body.hex(), fields=fields))
    one, = hits
    return one


def linked_caller(exe, reader):
    # The real call must be reachable from the archive wrapper, even when a second user is retained.
    rows = []
    for addr, names in exe.entries.items():
        for name, size in names:
            if "archive_lookup4read17" not in name:
                continue
            for at, rel in exe.rels.items():
                if not addr < at <= addr+size-4:
                    continue
                symbol = exe.names.get_symbol(rel["r_info_sym"])
                if symbol["st_value"] + rel["r_addend"] + 4 != reader:
                    continue
                code = exe.text_at(addr, size)
                require(rel["r_info_type"] == 4 and code[at-addr-1] == 0xe8, "Rust wrapper direct call")
                rows.append(dict(name=name, start=addr, bytes=size, link_field=at-addr, body=code.hex()))
    record, = rows
    return record


def capture(directory, profile, target, inputs):
    objects = load_objects(directory/"objects")
    exe = Executable(directory/"probe")
    row, = refs.windows(directory/"objects", target, [ENTRY], None)
    del row["body"]  # classifier adds a target-derived partial overlay, never keep that
    row["harness"] = HERE.name+"/"+profile
    for f in row["fields"]:
        trim_location(f["compiled"])
    verify.check(target, row)
    info, code, raw = exe.read(row, objects, 0)
    prelink = function(objects, LENGTH)
    require(bytes.fromhex(prelink["body"]) == code and info["object_sha256"] == prelink["object_sha256"],
            "must use the actual object selected by the linker")
    if profile == "linked":
        require(bytes.fromhex(inputs["body"]) == code, "detached ET_REL bytes")
        for a, f, rel in zip(inputs["fields"], row["fields"], info["fields"], strict=True):
            require(a["addend"] == rel["object_addend"] and
                    all(f[k] == a[k] for k in ("kind", "delta", "offset", "compiled")), "detached classifier")
    linked = refs.uc.Image((directory/"probe").read_bytes()).frame(info["start"])
    got = dict(probe_sha256=exe.digest, row=row, link=info, raw=raw.hex(), linked_frame=frame_dict(linked),
               prelink=prelink)
    if profile == "linked":
        got["caller"] = linked_caller(exe, info["start"])
    if profile == "trial":
        got["unretained"] = function(load_objects(directory/"unretained"), 5408)
    if profile != "jem":
        got["library"] = function(load_objects(directory/"library"), LENGTH)
    print(profile, "probe", exe.digest, "reader", hex(info["start"]), score(row), "/", len(row["fields"]))
    for name in ("unretained", "library", "prelink"):
        if name in got:
            s = got[name]
            print(name, s["bytes"], "B", s["sha256"], len(s["relocs"]), "relocations",
                  len(s["frame"]["cfa"])//2, "CFA bytes", len(s["frame"]["sites"]), "sites")
    print(dict(Counter(f["class"] for f in row["fields"])))
    check_link(row, info, code, raw)
    return got


def main():
    folder = Path(sys.argv[1])
    inputs = detach(folder/"linked/objects")
    (folder/"detached.json").write_bytes(encode(inputs))
    print("detached compiler-only", digest(encode(inputs)))
    target = refs.Target()
    require(digest(target.elf.data) == SHA, "wrong ELF")
    profiles = ["linked"] if sys.argv[2:] == ["--linked"] else ["trial", "jem", "scalars", "linked"]
    builds = {p: capture(folder/p, p, target, inputs) for p in profiles}
    (folder/"compiler.json").write_bytes(encode(builds))
    (folder/"records.json").write_bytes(encode([builds["linked"]["row"]]))
    if (HERE/"detached.json").exists():
        require(inputs == load(HERE/"detached.json"), "compiler roles changed")
        ref = load(HERE/"compiler.json")
        for p, data in builds.items():
            for case in ("library", "prelink", "unretained"):
                if case in data:
                    for name in ("body", "relocs", "frame", "exception_section"):
                        require(encode(data[case][name]) == encode(ref[p][case][name]), p+" "+case+" "+name)
            require(encode(data["row"]) == encode(ref[p]["row"]), p+" classifier results changed")
            require(encode(data["linked_frame"]) == encode(ref[p]["linked_frame"]), p+" linked unwind changed")
        print("fresh normalized inputs and classes reproduce")


if __name__ == "__main__":
    main()

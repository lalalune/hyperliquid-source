"""Capture whole post-ThinLTO sections without a node input. Run from the repository root."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

WI = Path("research/work-items")
sys.path.insert(0, str(WI / "RE-009-i3910-restore-drops"))
from capture import Compiler, check, digest

spec = importlib.util.spec_from_file_location("frame", WI / "RE-009-node115-i3910-pair-b/verify.py")
frame = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frame)

ROLES = {"parse": "ParseIntError", "time": "SystemTimeError", "msg": "MessageError", "post": "QuoteError"}


def singleton(rows, detail):
    items = list(rows)
    check(len(items) == 1, f"{detail} count {len(items)}")
    return items[0]


def capture(directory, tag):
    files = sorted(f for f in directory.glob("*.o") if any(
        pat in f.name for pat in ("probe.probe.", ".restore_words.", ".anyhow.", ".shlex.")))
    c = Compiler(files)

    def edge(k, off):
        return singleton(((f, to) for f, to in c.edges(k) if f["offset"] == off), (k, off))

    def child(k, off):
        f, to = edge(k, off)
        check(to and f["position"] == 0, "missing definition")
        return to

    def func(k):
        sec = c.section(k)
        check(k in c.symbols and sec.name.removeprefix(".text.unlikely.").removeprefix(".text.") == c.symbols[k], k)
        fields = [f for f, _ in c.edges(k)]
        check(all(f["kind"] in (2, 4, 9) and f["addend"] == -4 and
                  sec.data()[f["offset"]:f["offset"]+4] == bytes(4) for f in fields), "relocation")
        return dict(symbol=c.symbols[k], raw=sec.data().hex(), fields=fields)

    def data(k, length):
        sec = c.section(k)
        fields = [f for f, _ in c.edges(k)]
        check(sec.name.startswith(".data.rel.ro.") and len(sec.data()) == length and
              all((f["kind"], f["addend"], f["position"]) == (1, 0, 0) for f in fields), "table")
        return dict(raw=sec.data().hex(), fields=fields)

    root = singleton((k for k, name in c.symbols.items() if ROLES[tag] in name and
                     "drop_in_place$LT$anyhow..error..ErrorImpl$LT$" in name and len(c.section(k).data()) == 16),
                     tag)
    lazy = child(root, 11)
    check("LazyLock" in c.symbols[lazy] and len(c.section(lazy).data()) == 316, "child")
    eligible = []
    for key, name in c.symbols.items():
        if "anyhow5error" not in name or "9construct17h" not in name:
            continue
        for link, k in c.edges(key):
            if link["kind"] != 2 or not k or len(c.section(k).data()) != 48:
                continue
            boxed = child(k, 16)
            trait = child(boxed, 6)
            if child(trait, 0) == root:
                eligible.append((key, k, trait))
    ctor, table, trait = singleton(eligible, "constructor for "+tag)
    funcs = dict(drop=root, lazy=lazy, ctor=ctor)
    for off, role in enumerate(("object_drop", "object_ref", "object_boxed", "object_downcast",
                                "object_drop_front", "backtrace")):
        funcs[role] = child(table, off*8)
    for role in ("object_drop", "object_drop_front", "ctor"):
        check([k for _, k in c.edges(funcs[role]) if k == lazy] == [lazy], role+" child")
    borrowed = child(funcs["object_ref"], 7)
    display = child(trait, 40)
    check(child(display, 0) == root and child(display, 24) == child(trait, 32), "display supertrait")
    field, base = edge(funcs["object_downcast"], 8)
    pos = field["position"]
    typeid = c.section(base).data()[pos:pos+16]
    check(len(typeid) == 16, "TypeId")
    name = c.symbols[root]
    obj = frame.Elf((directory/root[0]).read_bytes(), 1)
    obj.function(name, 16)
    rel = list(obj.rels(".eh_frame"))
    start = singleton((o-8 for o, _, label, _ in rel if label == ".text."+name), "frame")
    eh = obj.get(".eh_frame")
    cie = start+4-struct.unpack_from("<I", eh, start+4)[0]
    cf, ff = frame.record(eh, cie), frame.record(eh, start)
    check([r for r in rel if cie <= r[0] < cie+len(cf) or start <= r[0] < start+len(ff)] ==
          [(start+8, 2, ".text."+name, 0)], "unexpected CIE or FDE references")
    compiled = {key: func(k) for key, k in funcs.items()}
    print(tag, name, "TypeId", typeid.hex(), "sizes", {k: len(r["raw"])//2 for k, r in compiled.items()})
    return dict(functions=compiled, typeid=typeid.hex(),
                tables=dict(error=data(table, 48), inner=data(borrowed, 88),
                            boxed=data(trait, 88), display=data(display, 32)),
                cie=cf.hex(), fde=ff.hex(), file=root[0], object_sha256=digest(obj.data))


def main(base):
    builds = {tag: capture(base/tag, tag) for tag in ROLES}
    (base/"objects.json").write_text(json.dumps(builds, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

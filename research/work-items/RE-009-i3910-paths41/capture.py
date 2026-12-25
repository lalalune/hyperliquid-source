"""Read the original Linux compiler objects without a node input."""
import argparse
from pathlib import Path

from inputs import u, sha, check, encode


def extract(directory):
    objects, sections = {}, {}
    for f in sorted(directory.glob("*/*.o")):
        obj = u.Object(f.read_bytes())
        group = f.parent.name
        path = group+"/"+f.name
        objects[path] = sha(obj.data)
        for names, i, offset, size in obj.functions():
            key = None
            name = names[0]
            if group == "liner-1":
                key = {346: "flush", 133: "option", 566: "append_alternate"}.get(size)
            elif group == "liner-16":
                key = {354: "append", 125: "option_alternate", 325: "flush_alternate",
                       209: "io", 292: "open"}.get(size)
                if size == 103 and "Liner6writer" in name:
                    key = "panic"
            elif group == "paths-1":
                if size == 20 and "string" in name:
                    key = "string"
                if size == 120 and "LimitedDisplay" in name:
                    key = "display"
            elif group == "state-2" and size == 965:
                key = "family"
            elif group == "sorted-12" and size in (179, 2055, 143) and "alloc" in name:
                key = {179: "dedup", 2055: "bulk", 143: "iter"}[size]
            if group.startswith("sorted-") and "bulk_build" in name:
                key = "tree" if group == "sorted-12" else "tree_"+group
            if group == "split-12":
                if size in (1662, 660):
                    key = "bulk_shared" if size == 1662 else "steal"
                if size == 143:
                    key = "iter_" + name[-17:-1]
                if "bulk_build" in name:
                    key = "tree_shared"
            if not key:
                continue
            check(offset == 0 and key not in sections, "unique "+key)
            raw = obj.body(i, offset, size)[0]
            fields, constants = [], {}
            for off, (kind, sym, add) in sorted(obj.relocations(i).items()):
                fields.append([off, kind, add, obj.symbol(sym)])
                ix = obj.syms[sym][2]
                if kind == 2 and ix and obj.section_name(ix).startswith(".data.rel.ro"):
                    refs = {}
                    for k, (ty, j, a) in obj.relocations(ix).items():
                        child = obj.syms[j][2]
                        if child and obj.section_name(child).startswith(".rodata"):
                            refs[str(k)] = obj.section(child)[a:].hex()
                    constants[str(off)] = dict(raw=obj.section(ix).hex(), refs=refs)
            frame = obj.frame(i, offset)
            sections[key] = dict(section=i, symbol=name, object=path, raw=raw.hex(), sha256=sha(raw),
                                 fields=fields, data=constants, unwind={k: v.hex() if isinstance(v, bytes) else v
                                 for k, v in frame.items() if k in ("range", "cie", "cfa", "personality", "lsda", "types")})
    return dict(objects=objects, sections=sections)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("objects", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    report = extract(args.objects)
    data = encode(report)
    args.output.write_bytes(data)
    print(len(report["objects"]), "objects", len(report["sections"]), "sections", sha(data))
    for k, row in report["sections"].items():
        print(k, len(row["raw"])//2, row["sha256"], row["object"], row["section"])

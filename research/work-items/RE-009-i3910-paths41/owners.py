"""Extract complete post-ThinLTO sections for the two ownership contrasts."""
from pathlib import Path
from argparse import ArgumentParser

from inputs import u, sha, check, encode


def extract(directory):
    objects, sections = {}, {}
    for f in sorted(directory.glob("*/*.o")):
        obj = u.Object(f.read_bytes())
        group = f.parent.name
        path = group+"/"+f.name
        objects[path] = sha(obj.data)
        for names, i, offset, n in obj.functions():
            name = names[0]
            key = None
            if group.startswith("ownership-"):
                if n == 194:
                    key = "pairs" if "$LP$u64" in name and "Map" not in name else (
                          "rows" if "ptr54drop_in_place" in name else "iterator")
                elif n == 190:
                    key = "guard"
                elif n == 94 and "spawn" in name:
                    key = "short"
                elif n == 527 and "dispatch" in name:
                    key = "alternate_dispatch"
            else:
                if n == 115:
                    key = next(x for x in ["spawn", "wait", "plain"] if x in name)
                elif n in (20, 23):
                    key = "string" if n == 20 else "reference"
                elif n == 209 and "io" in name:
                    key = "io"
            if key is None:
                continue
            store = sections.setdefault(group, {})
            check(offset == 0 and key not in store, "unique "+group+" "+key)
            raw = obj.body(i, offset, n)[0]
            fields, literals = [], {}
            for k, (kind, sym, add) in sorted(obj.relocations(i).items()):
                fields.append([k, kind, add, obj.symbol(sym)])
                ix = obj.syms[sym][2]
                if kind == 2 and ix and obj.section_name(ix).startswith(".rodata"):
                    start, length = obj.syms[sym][3:5]
                    literals[str(k)] = obj.section(ix)[start:start+length].hex()
            fr = obj.frame(i, offset)
            store[key] = dict(section=i, symbol=name, object=path, raw=raw.hex(), sha256=sha(raw),
                              fields=fields, literals=literals, unwind={
                              k: v.hex() if isinstance(v, bytes) else v
                              for k, v in fr.items() if k in u.FIELDS})
    return dict(objects=objects, sections=sections)


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("objects", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    report = extract(args.objects)
    data = encode(report)
    args.output.write_bytes(data)
    print(len(report["objects"]), "objects", sum(map(len, report["sections"].values())), "sections", sha(data))
    for group, items in report["sections"].items():
        for key, row in items.items():
            print(group, key, len(row["raw"])//2, row["sha256"], row["object"], row["section"])

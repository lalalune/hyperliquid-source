"""Resolve sequence operations adjacent to the residual BTreeMap harnesses."""
import argparse
from collections import defaultdict
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-bulk-link/rebuild.py"))
V, R, M, D, G, Y, S, T, F, digest, read, require = (
    B[k] for k in ("V", "R", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


def locations(p):
    table = defaultdict(list)
    for q, z in p.slots.items():
        if not (p.base <= z < p.base + len(p.ro) and
                p.relro["sh_addr"] <= q <= p.relro["sh_addr"] + p.relro["sh_size"] - 24):
            continue
        _, n, line, col = struct.unpack("<QQII", read(p.relro, q, 24))
        if n > 240:
            continue
        name = p.ro[z-p.base:z-p.base+n]
        if b"library/" in name:
            table[name[name.index(b"library/"):], line, col].append(q)
    return table


def options(p, obj, ref, table):
    j, k, a, s = ref
    if k == 2:
        x, y = p.resolve(obj, s)
        sec = x.get_section(y["st_shndx"])
        if not sec.name.startswith(".rodata"):
            require(a == -4, "location addend")
            path, line, col = S["R"]["source_location"](x, y)
            name = path[path.index(b"library/"):]
            opts = sorted(table[name, line, col])
            return opts, "location", dict(path=name.decode(), line=line, column=col)
    return B["options"](p, obj, ref, table)


def load(p, args, facts, h, rows, source, compiled):
    place = args.build / "sites/x86_64-unknown-linux-gnu/release/deps"
    program, = {r["object"].split(".")[0] for r in rows}
    files = sorted(x for x in sorted(place.glob(program + ".*.rcgu.o"))
                   if x.name.split(".")[1].startswith(("hl_", "std-", "core-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    units = {}
    for r in rows:
        v = r["start"]
        member = r["object"]
        obj, t = p.symbols[r["symbol"]]
        if obj.filename != member:
            # Multiple CGUs emit the same local symbol. Recover the
            # original one while retaining access to external imports.
            if member not in units:
                units[member], _ = T["objects"]([place / member])
            selected, exact = units[member][r["symbol"]]
            require(obj.get_section(t["st_shndx"]).data() == selected.get_section(exact["st_shndx"]).data(),
                    "duplicate compiler bytes")
            facts["duplicates"][v] = dict(also=obj.filename, selected=member)
            obj, t = selected, exact
        group, hits = G["section"](p, obj, t)
        off, n = r["source_offset"], r["end"]-v
        key = r["source_body_sha256"]
        require(obj.filename == member and digest(group[2]) == key and v in hits and
                source[off:off+n] == group[2] and not r["tls"], "archived sequence method")
        require([(u["offset"], u["kind"], u["addend"], u["width"]) for u in r["relocations"]] ==
                [(j, k, a, 4) for j, k, a, _ in group[3]], "relocation layout")
        G["register"](p, v, group, facts)
        facts["sources"][v].update(candidates=hits, harness=h, original_offset=off, name=T["report_name"](t.name))
        compiled[key] = group
        yield v, group


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts["duplicates"] = {}
    table = locations(p)
    rows, raw = V["select"](p, args, facts, lambda r: "collections::btree" not in r["generic"])
    selected = [r for group in rows.values() for r in group]
    require(len(selected) == 79, "remaining sequence sites")
    compiled, predicted, controls = {}, {}, set()
    for h in sorted(rows):
        for v, group in load(p, args, facts, h, rows[h], raw, compiled):
            predicted[v] = B["place"](p, v, group, facts, controls,
                                      lambda ref: options(p, group[0], ref, table))
    B["previous"](p, args, facts, compiled, predicted, selected)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

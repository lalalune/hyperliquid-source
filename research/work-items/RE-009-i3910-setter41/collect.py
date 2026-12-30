"""Collect unlinked Rust monomorphizations and independent, unexecuted PIE controls."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
CL = WI/"RE-009-i3910-clone38"
sys.path[:0] = [str(CL), "tools"]
import unwind_compare_115 as u
from capture import check, compiler_data, encode, field, files, raw, select, sha, sources


def load(p):
    return json.loads(p.read_bytes())


def terminal(f):
    pair = [(off, sym) for off, kind, _, sym in f["fields"] if kind == 4 and sym != "_Unwind_Resume"][-2:]
    check(len(pair) == 2 and pair[0][1] == pair[1][1], "terminal pair")
    return [k for k, sym in pair], pair[0][1]


def negative(units):
    rows = []
    for _, _, names, _, _, n in units:
        if "clone_subtree" not in names[0] or n not in (1205, 1288):
            continue
        f = select(units, names[0])
        offsets, sym = terminal(f)
        d = select(units, sym)
        rows.append(dict(size=n, sha256=sha(raw(f)), section=f["section"], object=f["unit"],
                         offsets=offsets, destructor=sym, child_size=len(raw(d)), child_sha256=sha(raw(d)),
                         child_unit=d["unit"], child_section=d["section"]))
    check({r["size"] for r in rows} == {1205, 1288}, "missing trial")
    return rows


def linked(im, f):
    a, = {im.symbols[n] for n in f["symbols"] if n in im.symbols}
    n = len(raw(f))
    code = im.body(a, n)
    check(im.fdes[a]["end"] == a+n and u.same_code(raw(f), [(k, 4) for k, *_ in f["fields"]], code),
          "linked code")
    e = {}
    for k, kind, add, name in f["fields"]:
        if kind == 4 and name != "_Unwind_Resume":
            dest = a+k-add+struct.unpack_from("<i", code, k)[0]
            check(im.symbols[name] == dest, "linked call")
            e[str(k)] = dest
    return dict(address=a, sha256=sha(code), calls=e)


def collect(root):
    out = {}
    for name in ("plain", "extra", "legacy", "layout", "probe"):
        units = files(root/name, "clone_maps.clone_maps.*.rcgu.o")
        out[name] = negative(units)
    image = (root/"probe"/"clone_maps").read_bytes()
    im = u.Image(image)
    selected, roles = {}, {}
    for _, _, symbols, index, _, n in units:
        if "clone_subtree" not in symbols[0]:
            continue
        root_fn = select(units, symbols[0])
        offsets, sym = terminal(root_fn)
        first = select(units, sym)
        if len(raw(first)) != 196 or "4core3ptr" not in sym:
            continue
        itr = select(units, field(first, 98), 938)
        later, = [g for _, identity, names, _, _, size in units
                  if size == 196 and identity == first["unit"] and names[0].startswith("_ZN99_")
                  for g in [select(units, names[0])] if g["fields"] == first["fields"]]
        peer, = [h for _, _, names, _, _, _ in units if "clone_subtree" in names[0]
                 for h in [select(units, names[0])] if terminal(h)[1] in later["symbols"]]
        check(raw(later) == raw(first) and later["unwind"] == first["unwind"], "drop mismatch")
        label, = [key for key, suffix in (("set", "set_val..SetValZST"), ("u8", "$C$u8$GT$"),
                                         ("u32", "$C$u32$GT$"), ("u64", "$C$u64$GT$"),
                                         ("array", "$u5b$u8$u3b$$u20$20$u5d$")) if suffix in sym]
        check(label not in roles, "role duplicate")
        row = {}
        for kind, fn in (("glue", first), ("iterator", itr), ("clone", root_fn),
                         ("alternate", later), ("different_clone", peer)):
            k = str(fn["section"])
            check(fn["unit"] == first["unit"], "separate units")
            selected[k] = fn
            row[kind] = dict(section=fn["section"], **linked(im, fn))
        for column in ("section", "address"):
            positions = [row[key][column] for key in ("glue", "iterator", "clone", "alternate")]
            check(positions == sorted(set(positions)), "linker order")
        roles[label] = row
    check(set(roles) == {"set", "u8", "u32", "u64", "array"}, "role census")
    f = selected[str(roles["set"]["clone"]["section"])]
    data = {str(k): compiler_data(units, f, k) for k, kind, _, _ in f["fields"] if kind == 2}
    prev = load(CL/"compiler.json")
    for k, v in data.items():
        check(v["raw"] == prev["data"][k]["raw"] and
              v.get("filename") == prev["data"][k].get("filename"), "literal")
    o, = [o for o, identity, _, idx, _, _ in units if identity == f["unit"] and idx == f["section"]]
    fi, lo, hi = o._sites[f["section"], 0][:3]
    table, displacement = o.place(o.relocations(fi)[lo+17])
    check(displacement == 0 and not o.relocations(table), "exception section")
    exc = o.section(table)
    check(exc == bytes.fromhex(f["unwind"]["lsda"])+bytes(3), "exception bytes")
    return dict(pie_sha256=sha(image), roles=roles, functions=selected, data=data, trials=out,
                source_frame=o.section(fi)[lo:hi].hex(), exceptions=exc.hex())


def verify(model):
    log = (HERE/"build.log").read_text(encoding="utf-8")
    for name in (*HERE.glob("*.rs"), HERE/"allocator.c", HERE/"linker.sh", WI/"RE-009-i3910-treemap37/adapter.rs"):
        check(sha(name.read_bytes())+"  " in log, "source pin "+str(name))
    check(model["pie_sha256"]+"  probe/clone_maps" in log, "PIE pin")
    for f in model["functions"].values():
        check(f["unit"]["sha256"]+"  probe/"+f["unit"]["file"] in log, "unit pin")
    for label, row in model["roles"].items():
        obj = {k: model["functions"][str(r["section"])] for k, r in row.items()}
        for src, dest in (("clone", "glue"), ("different_clone", "alternate"),
                          ("glue", "iterator"), ("alternate", "iterator")):
            keys, callee = terminal(obj[src])
            check(callee in obj[dest]["symbols"], "symbol chain")
            check(all(row[src]["calls"][str(k)] == row[dest]["address"] for k in keys), "real link")
        check(raw(obj["glue"]) == raw(obj["alternate"]) and
              obj["glue"]["fields"] == obj["alternate"]["fields"] and
              obj["glue"]["unwind"] == obj["alternate"]["unwind"], "roles not interchangeable")
        for column in ("section", "address"):
            seq = [row[k][column] for k in ("glue", "iterator", "clone", "alternate")]
            check(seq == sorted(set(seq)), "discriminator")
    check(load(CL/"compiler.json")["sources"] == sources(), "scanner and support pins")


if __name__ == "__main__":
    result = collect(Path(sys.argv[1]))
    verify(result)
    if "--export" in sys.argv:
        (HERE/"compiler.json").write_bytes(encode(result))
    else:
        check(encode(result) == (HERE/"compiler.json").read_bytes(), "compiler drift")
    print("rustc and LLD projection", sha(encode(result)))

"""RE-012 #3921. Compare the complete outcomeTemplates collector in node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, q, relocs, resolve = (prior[k] for k in ("base", "q", "relocs", "resolve"))
sha, require = q["sha"], q["require"]
ALLOC, ERROR, FREE, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "FREE", "COPY", "RESUME"))
COLLECT, NEXT, DROP, VEC = 0x2EE5920, 0x2EE44B0, 0x2EE7BC0, 0x2EE9120
TREE, RING, CLONE = 0x2F07960, 0x2EE1350, 0x2F0B910
WINDOW_PREFIX = "node115-info-outcome-templates-"
LABEL = "outcomeTemplates collector over ring and tree with 152-byte owned rows"
GROW = prior["GROW"]
PANIC = ("panic_in_cleanup", 9, 0x64DF4C0)
STEP = ("4next17", 4, NEXT)
PAIR = ("ptr67drop_in_place", 4, DROP)
CLEAN = ("ptr90drop_in_place", 4, VEC)
UNWRAP = ("unwrap_failed", 9, 0x64DF830)
FOLD = ("4fold17", 4, 0x2ED54A0)
QUEUE = ("ptr103drop_in_place", 4, 0x2EDFDD0)
PLAN = {
    COLLECT: (670, "SpecFromIter", [STEP, ERROR, ALLOC, COPY, COPY, STEP, GROW, PAIR, PANIC,
                                   CLEAN, PAIR, RESUME, PANIC]),
    TREE: (520, "4next17", [("anon.", 2, 0x6461708), UNWRAP, ("anon.", 2, 0x6461658), UNWRAP]),
    RING: (905, "5clone17", [ERROR, ALLOC, GROW, prior["MOVE"], COPY, ("8try_fold17", 4, 0x2ED56F0),
                             FOLD, FOLD, ERROR, QUEUE, RESUME, QUEUE, RESUME]),
    **{a: prior["PLAN"][a] for a in (GROW[2], 0x2EF3680)},
}
def route(node):
    table = 0x6442C40
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if table <= a < table + 32}
    require(rel == {table: (8, 0x29EC2E0), table + 24: (8, 0x297A8E0)}, "poll bindings")
    raw = node.read(table, 32, ".data.rel.ro")
    require(struct.unpack("<QQQQ", raw) == (0, 32, 8, 0), "vtable layout")
    ins = {i.address: i for i in node.instructions(0x297F710)}
    load, call = ins[0x297F774], ins[0x297F790]
    require(load.mnemonic == "lea" and load.address + load.size + load.disp == table
            and call.mnemonic == "call" and call.op_str == "qword ptr [rax + 0x18]", "poll site")
    edges = []
    for start, dest, sites in [
        (0x297A8E0, 0x29CE780, [0x297A92C]),
        (0x29CE780, 0x2A588D0, [0x29CE7F9, 0x29CF002]),
        (0x2A588D0, COLLECT, [0x2A58C05, 0x2A58EA5]),
        (COLLECT, NEXT, [0x2EE593C, 0x2EE5AA5]), (COLLECT, DROP, [0x2EE5B89, 0x2EE5BAB]),
        (COLLECT, VEC, [0x2EE5B9C]), (NEXT, TREE, [0x2EE451F]),
        (NEXT, RING, [0x2EE47A6]), (NEXT, CLONE, [0x2EE4789]),
    ]:
        calls = [i for i in node.instructions(start) if i.mnemonic == "call" and i.op_str == hex(dest)]
        require([i.address for i in calls] == sites, "caller chain")
        edges.append(dict(caller=node.frame(start), target=hex(dest),
                          sites={hex(i.address): i.bytes.hex() for i in calls}))
    return dict(edges=edges, table=hex(table), raw=raw.hex(), relative=rel,
                poll=node.read(load.address, call.address + call.size - load.address, ".text").hex(),
                common=base["bindings"](node))


def pool(node, obj, funcs):
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data())}
    require(rel[PANIC[2]] == (8, 0x1680CAB), "panic")
    k, add = rel[prior["MOVE"][2]]
    require(k & 0xffffffff == 6 and add == 0 and
            elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name == "memmove", "memmove")
    _, tree, sec = funcs[TREE]
    locs = {}
    for ref, (_, kind, va) in zip(relocs(tree, sec.name), PLAN[TREE][2], strict=True):
        if kind != 2:
            continue
        owner, loc = resolve(obj, ref[2])
        data = loc.data()
        require(node.read(va, 24, ".data.rel.ro") == data and rel[va] == (8, 0x43A956), "location")
        (o, k, _, add, sym), = relocs(owner, loc.name)
        require((o, k, add, sym["st_value"]) == (0, 1, 0, 0), "path pointer")
        n = int.from_bytes(data[8:16], "little")
        path = owner.get_section(sym["st_shndx"]).data()[:n]
        require(path == node.read(0x43A956, n, ".rodata") and path.endswith(b"btree/navigate.rs"), "path")
        locs[hex(va)] = [data.hex(), path.decode()]
    return locs


def collector(obj):
    owner, sec = resolve(obj, "templates")
    edge, = [r for r in relocs(owner, sec.name) if "SpecFromIter" in r[2]]
    require(edge[1] == 4 and edge[3] == -4, "collector linkage")
    return edge[2], *resolve(obj, edge[2], owner)


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    funcs = {COLLECT: collector(obj)}
    for a in (COLLECT, GROW[2]):
        _, e, s = funcs[a]
        for r, (_, _, va) in zip(relocs(e, s.name), PLAN[a][2], strict=True):
            if va in (NEXT, GROW[2], DROP, VEC, 0x2EF3680):
                require(funcs.setdefault(va, (r[2], *resolve(obj, r[2], e)))[0] == r[2], "repeat")
    _, e, s = funcs[NEXT]
    for va, frag in [(TREE, "btree..map..Iter"), (RING, "vec_deque..VecDeque"), (CLONE, "BTreeMap")]:
        r, = [r for r in relocs(e, s.name) if frag in r[2]]
        require(r[1] == 4 and r[3] == -4, "clone path")
        funcs[va] = (r[2], *resolve(obj, r[2], e))
    helpers = {}
    for va, plan in PLAN.items():
        name, e, s = funcs[va]
        require(plan[1] in name, "symbol")
        result = base["compare"](node, e, s, va, plan)
        result["symbol"] = name
        if va != COLLECT:
            helpers[hex(va)] = result
            continue
        body, row = s.data(), result
        mask = {f["offset"] + i for f in row["fields"] for i in range(4)}
        spans = [a for a, frames in node.frames.items() if len(frames) == 1 and frames[0]["end"] - a == len(body)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                          enumerate(zip(node.code(a), body, strict=True)))]
        require(matches == [va], "nonunique specialization")
        print("same-size matches", len(matches), "/", len(spans))
        for pos in range(len(body)):
            changed = bytearray(body)
            changed[pos] ^= 1
            require((base["place"](va, changed, row["fields"]) == node.code(va)) == (pos in mask),
                    "mask leakage")
        row.update(start=va, end=va+len(body), label=LABEL, source_offset=0, examined=len(spans),
                   matches=list(map(hex, matches)), source_body_sha256=row.pop("raw_sha256"),
                   relocations=row.pop("fields"))
    gaps = {}
    for va, expected in [(NEXT, 1208), (DROP, 40), (VEC, 225), (CLONE, 1289)]:
        name, e, s = funcs[va]
        require(len(s.data()) == expected, "probe extent")
        gap = dict(fde=node.frame(va), symbol=name, target=node.code(va).hex(), raw=s.data().hex(),
                   fields=[r[:4] for r in relocs(e, s.name)])
        if len(node.code(va)) == expected:
            mask = {r[0]+j for r in gap["fields"] for j in range(4)}
            gap["differences"] = [i for i, (x, y) in enumerate(zip(s.data(), node.code(va), strict=True))
                                  if x != y and i not in mask]
            require(len(gap["differences"]) == 129, "clone residual")
        print(hex(va), expected, "vs", len(node.code(va)), "unmatched")
        gaps[hex(va)] = gap
    name, e, s = collector(prior["objects"](build / "no_lower_bound"))
    require(len(s.data()) == 448, "lower bound control")
    lock = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [lock / "Cargo.toml", lock / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs", Path(prior["__file__"]), Path(base["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=[row], route=route(node), locations=pool(node, obj, funcs),
               helpers=helpers, gaps=gaps, no_lower_bound=dict(symbol=name, raw=s.data().hex(),
               fields=[r[:4] for r in relocs(e, s.name)]),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), body


ROOTS = {COLLECT: LABEL}
def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="Rust outcomeTemplates hybrid iterator collection",
                            boundary_basis="Full #115 FDE, outcomeTemplates closure calls, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))

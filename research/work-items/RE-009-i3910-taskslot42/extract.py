"""Read only Rust ET_REL outputs, never the captured executable."""
from pathlib import Path
import sys
import struct

sys.path.insert(0, "research/work-items/RE-009-i3910-tokio39")
from project import check, encode, only, raw, sections, sha, task_data, u

# Whole unlinked section hashes of the original census, verified after placement.
JOIN = "e682e67d3b1a545211b512a4cf80125dc88db3c85a119a943f19caa0db54ab24"
STOP = "4e6f4e538724d23143a327a41411ccad4e6fbc6e43a41aed416c60ef462338cf"
COMPLETE = "6fcb35497b94a9df37e311563057614f765f7167fdab4e4cd4dbb927b3f3e330"
SET_STAGE = "6e70d80dabe8fdba2354aaf40c657b832f64bbb8f022c795bb1393cb35e7a0b8"
ROLES = ("poll", "schedule", "dealloc", "output", "join", "abort", "shutdown")
SIGNS = ("raw4poll", "raw8schedule", "raw7dealloc", "raw15try_read_output",
         "raw21drop_join_handle_slow", "raw17drop_abort_handle", "raw8shutdown")


def grab(o, f, j):
    names, _, x, n = only((r for r in o.functions() if r[1] == j), "one complete function")
    b = o.section(j)
    check(x == 0 and len(b) == n, "section length")
    fields = []
    for k, (ty, s, add) in sorted(o.relocations(j).items()):
        check(ty in (2, 4, 9, 22, 23) and b[k:k+4] == bytes(4), "code field")
        fields.append([k, ty, add, o.symbol(s)])
    frame = o.frame(j, x)
    check(frame and frame["range"] == n, "unwind range")
    unwind = {k: list(v) if isinstance(v, tuple) else v.hex() if isinstance(v, bytes) else v
              for k, v in frame.items() if k in u.FIELDS}
    return dict(unit=f, unit_sha256=sha(o.data), section=j, symbols=names, raw=b.hex(),
                fields=fields, unwind=unwind)


def tables(o):
    for j in sorted(o.rela):
        if o.sh[j][5] != 80:
            continue
        rs = o.relocations(j)
        if sorted(rs) != list(range(0, 56, 8)):
            continue
        names = [o.symbol(rs[k][1]) for k in sorted(rs)]
        if not all(t in n for t, n in zip(SIGNS, names, strict=True)):
            continue
        check(all(ty == 1 and add == 0 for ty, _, add in rs.values()), "R_X86_64_64")
        check(o.section(j)[:56] == bytes(56), "blank compiler pointers")
        entries = {role:o.syms[rs[8*i][1]][2] for i, role in enumerate(ROLES)}
        if not all(entries.values()):
            continue
        yield dict(section=j, entries=entries, names=names, tail=list(struct.unpack_from("<3Q", o.section(j), 56)),
                   lengths={k:o.sh[v][5] for k, v in entries.items()})


def target(o, j, field):
    ty, s, add = o.relocations(j)[field]
    check((ty,add) == (4,-4), "direct reference")
    return o.syms[s][2]


def census(path):
    o, f = only(sections(path, "tasks.deps_tasks-*.o"), "task ET_REL")
    all_tables = list(tables(o))
    related = []
    for item in all_tables:
        m = item["entries"]
        drop = sha(o.section(m["join"])) == JOIN
        stop = sha(o.section(m["shutdown"])) == STOP
        if drop or stop:
            related.append(dict(item, join_match=drop, shutdown_match=stop))
    pairs = [t for t in related if t["join_match"] and t["shutdown_match"]]
    check(len(related) == 6 and len(pairs) == 2, "retain all table alternatives")
    choice = only((t for t in pairs if t["lengths"]["output"] == 226), "range output")
    indices = dict(choice["entries"])
    indices["complete"] = target(o, indices["shutdown"], 168)
    indices["set_stage"] = target(o, indices["join"], 94)
    indices["cell"] = target(o, indices["join"], 193)
    check(sha(o.section(indices["complete"])) == COMPLETE, "completion from table")
    for key, fields in {"shutdown": {109:"set_stage",160:"set_stage",187:"cell"},
                        "complete": {84:"set_stage",233:"cell"}, "dealloc": {8:"cell"},
                        "abort": {43:"cell"}}.items():
        for k, role in fields.items():
            check(target(o, indices[key], k) == indices[role], "one specialization")
    functions = {key:grab(o,f,j) for key,j in indices.items()}
    descriptors = task_data(path, {k:functions[k] for k in ("join", "shutdown", "complete")})
    return dict(functions=functions, descriptors=descriptors, all_tables=len(all_tables),
                related=related, selection=choice)

def range_model(path):
    o, f = only(sections(path,"*rangecrate*.o"), "range library")
    tab = only(tables(o), "one blocking task")
    indices = dict(tab["entries"])
    tokens = dict(set_stage="9set_stage", cell="..core..Cell", core_stage="..core..CoreStage",
                  stage="..core..Stage", complete="8complete")
    for key, tok in tokens.items():
        indices[key] = only((j for ns,j,x,n in o.functions() if tok in ns[0] and "boxed..Box" not in ns[0]), key)
    check(sha(o.section(indices["set_stage"])) == SET_STAGE, "historical range closure")
    check(target(o,indices["set_stage"],284) == indices["stage"] and
          target(o,indices["cell"],180) == indices["core_stage"], "two distinct drop types")
    return dict(table=tab, functions={key:grab(o,f,j) for key,j in indices.items()})


def controls(parent):
    result = {}
    for alias in ("p1", "p16", "l1", "l2", "l16", "m1", "r1", "u1"):
        rows = []
        glob = "probe.probe.*.o" if alias.startswith("p") else "*rangecrate*.o"
        for o, f in sections(parent/alias, glob):
            allowed = None
            if alias == "m1":
                stages = {j for ns,j,x,n in o.functions() if "..core..Stage" in ns[0] and
                           "rangecrate..spawn.." in ns[0]}
                candidate = only((j for ns,j,x,n in o.functions() if "9set_stage" in ns[0]
                                  and n == 351 and target(o,j,284) in stages), "mixed archive")
                tab = only((q for q in tables(o) if q["lengths"]["join"] == 473 and
                           any(o.syms[s][2] == candidate for ty,s,add in o.relocations(q["entries"]["join"]).values())),
                           "mixed table")
                allowed = set(tab["entries"].values()) | {candidate}
                for k in tuple(allowed):
                    allowed.update(o.syms[s][2] for ty,s,add in o.relocations(k).values() if ty == 4)
            for ns, j, x, n in o.functions():
                if allowed is not None and j not in allowed:
                    continue
                if any(t in ns[0] for t in ("9set_stage","drop_join_handle_slow","raw8shutdown",
                            "raw4poll","8complete","..core..Cell","..core..Stage","..core..CoreStage",
                            "15try_read_output")):
                    rows.append(dict(unit=f, unit_sha256=sha(o.data), section=j, symbol=ns[0],
                                     size=n, sha256=sha(o.section(j))))
        check(rows, "control build "+alias)
        result[alias] = rows
    return result


def capture_all(parent):
    return dict(tasks=census(parent/"cap"), archive=range_model(parent/"l1"), controls=controls(parent))


if __name__ == "__main__":
    sys.stdout.buffer.write(encode(capture_all(Path(sys.argv[1]))))

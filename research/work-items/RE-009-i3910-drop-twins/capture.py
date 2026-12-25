"""Read post-ThinLTO ET_REL inputs and upstream compiler captures only."""
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = "research/work-items/"
OPTIONS = WORK + "RE-009-i3910-options-link/compiler.json"
FAMILY = WORK + "RE-009-i3910-family-link/compiler.json"


def sha(data):
    return sha256(data).hexdigest()


def sources(root):
    files = (OPTIONS, FAMILY, "src/node115-base/Cargo.toml", "src/node115-base/Cargo.lock",
             WORK + "RE-009-i3910-storage-residual-rebuilds/harness/btmap/src/lib.rs",
             WORK + "RE-009-node115-abci-round-outcome-map/probe/alloc.rs")
    local = ("roots.rs", "owners.rs", "records.rs", "buffer.rs", "build.sh")
    return {**{f: sha((root / f).read_bytes()) for f in files},
            **{f: sha((HERE / f).read_bytes()) for f in local}}


def capture(root, directory):
    from byte_progress import require
    from unwind_compare_115 import Object, parse_lsda

    funcs, rows, tables = {}, {}, {}
    for path in sorted(directory.glob("*.rcgu.o")):
        if path.name.split(".")[1] not in ("buffer", "sample", "librecords", "libowners", "libhl_resid_btmap"):
            continue
        o = Object(path.read_bytes())
        for names, sec, start, size in o.functions():
            for name in names:
                if path.name.startswith("buffer.") and "BufWriter" not in name:
                    continue
                require(name not in funcs, "duplicate probe definition")
                funcs[name] = (o, sec, start, size)

    def select(size, token):
        return sorted(n for n, (_, _, _, length) in funcs.items() if token in n and length == size)

    def single(size, token):
        name, = select(size, token)
        return name

    def edge(name, off):
        o, sec, _, _ = funcs[name]
        return o.symbol(o.relocations(sec)[off][1])

    def contents(name, off):
        o, sec, _, _ = funcs[name]
        t, i, a = o.relocations(sec)[off]
        _, _, dest, ofs, size = o.syms[i]
        require((t, a) == (2, -4) and dest > 0, "local PC32")
        return o, dest, o.section(dest)[ofs:ofs+size] if size else o.section(dest)[ofs:]

    def record(key, name):
        o, sec, start, size = funcs[name]
        b = o.section(sec)
        require(start == 0 and size == len(b), "whole .text section")
        fields = [[k, t, a, o.symbol(i)] for k, (t, i, a) in sorted(o.relocations(sec).items())]
        require(all(t in (2, 4, 9) and a == -4 and b[k:k+4] == bytes(4) for k, t, a, _ in fields),
                "compiler field")
        frame = o.frame(sec, 0)
        require(frame["range"] == size and not frame["types"], "ET_REL frame")
        rows[key] = dict(raw=b.hex(), fields=fields, symbol=name, cie=frame["cie"].hex(),
                         cfa=frame["cfa"].hex(), lsda=(frame["lsda"] or b"").hex(),
                         personality=frame["personality"])
        return name

    buf = record("buffer", single(103, "BufWriter"))
    record("writer", edge(buf, 23))
    record("table", single(50, "records..Table"))
    current = record("current", single(160, "records..Current"))
    for k, off in ((5, 8), (8, 20), (14, 32)):
        child = record("route" + str(k), edge(current, off))
        require(f"{k}_usize" in child, "route width")
        record("tree" + str(k), edge(child, 85))
    bulk = record("bulk", single(1733, "9bulk_push"))
    for label, field in (("into", 888), ("option", 1622), ("dedup", 1713)):
        record(label, edge(bulk, field))
    require(edge(bulk, 888) == edge(edge(bulk, 1713), 12) and
            edge(bulk, 1622) == edge(edge(bulk, 1713), 72), "collector helper linkage")
    for key, size in (("map", 210), ("wide", 30)):
        names = [name for name in select(214, "BTreeMap") if funcs[edge(name, 114)][3] == size]
        name = record(key, names[0])
        guard = record(key + "_guard", edge(name, 196))
        require(edge(name, 98) == edge(name, 135) == edge(guard, 21) == edge(guard, 71)
                and edge(name, 114) == edge(guard, 38), "map and guard edges")
        if key == "wide":
            record("wide_arc", edge(name, 114))

    for new in select(31, "anyhow..Error$GT$3new"):
        name = edge(new, 21)
        o, sec, raw = contents(name, 8)
        rel = o.relocations(sec)
        require(raw == bytes(48) and sorted(rel) == list(range(0, 48, 8))
                and all((t, a) == (1, 0) for t, _, a in rel.values()), "anyhow vtable")
        methods = [o.symbol(rel[i][1]) for i in sorted(rel)]
        ref, section, _ = contents(methods[1], 7)
        display = ref.symbol(ref.relocations(section)[32][1])
        require("7Display3fmt" in display, "reference trait table")
        key = "integer" if "15TryFromIntError" in display else "format"
        require(key == "integer" or "4core3fmt" in display and "5Error" in display, display)
        require(key not in tables, "duplicate type")
        type_id = contents(methods[3], 8)[2][:16]
        require(len(type_id) == 16, "downcast constant")
        record(key, name)
        record(key + "_new", new)
        for i, label in enumerate(("drop", "ref", "box", "cast", "front", "backtrace")):
            record(key + "_" + label, methods[i])
        require(edge(name, 134) == edge(methods[0], 18) == edge(methods[4], 18), "cleanup symbol")
        tables[key] = dict(display=display, type_id=type_id.hex(), slots=methods)
    require(set(tables) == {"format", "integer"}, "missing type")

    # Real rocksdb 0.21.0 monomorphizations from two prior Linux probe builds.
    opt = json.loads((root / OPTIONS).read_text())
    fam = json.loads((root / FAMILY).read_text())["sections"]
    for key in ("options", "block", "release", "descriptors"):
        a, b = opt[key], fam[key]
        require(a["raw"] == b["raw"] and [x[:3] for x in a["fields"]] == [x[:3] for x in b["fields"]],
                "two options exports disagree")
        row = {k: a[k] for k in ("raw", "fields", "symbol", "cie")}
        row["cfa"] = a["fde"][32:]
        row["personality"] = "rust_eh_personality" if a["lsda"] else None
        row["lsda"] = ""
        if a["lsda"]:
            data = bytes.fromhex(a["lsda"])
            decoded = parse_lsda(data, 0, len(data), lambda *_: None)
            require(not decoded["types"], key)
            row["lsda"] = decoded["raw"].hex()
        rows[key] = row
    return dict(sources=sources(root), bodies=rows, tables=tables)

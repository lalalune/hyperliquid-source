"""Project the compiler objects. This module never opens the target."""
from hashlib import sha256
from pathlib import Path


def digest(raw):
    return sha256(raw).hexdigest()


def extract(directory, bank):
    from byte_progress import require
    from unwind_compare_115 import Object

    funcs = {}
    for path in sorted([*directory.glob("model.model*.rcgu.o"), *directory.glob("model.core-*.rcgu.o")]):
        obj = Object(path.read_bytes())
        for names, sec, at, size in obj.functions():
            for name in names:
                if path.name.startswith("model.core-") and "Ipv4Addr" not in name:
                    continue
                require(name not in funcs, "duplicate definition")
                funcs[name] = obj, sec, at, size

    def select(*parts, extent=None):
        key, = [name for name, (_, _, _, size) in funcs.items()
                if all(p in name for p in parts) and extent in (None, size)]
        return key

    def read(name):
        obj, sec, at, size = funcs[name]
        data = obj.section(sec)
        require(not at and len(data) == size, "expected a whole .text section")
        frame = obj.frame(sec, at)
        require(frame["range"] == size and frame["personality"] is None
                and frame["lsda"] is None, "unexpected FDE or LSDA")
        rels = obj.relocations(sec)
        require(all(t in (2, 4, 9) and a == -4 and data[k:k+4] == bytes(4)
                    for k, (t, _, a) in rels.items()), "unexpected field or addend")
        body = dict(raw=data.hex(), fields=[[k, t, a] for k, (t, _, a) in sorted(rels.items())],
                    cie=frame["cie"].hex(), cfa=frame["cfa"].hex())
        key = digest(data)
        require(bank.setdefault(key, body) == body, "inconsistent equal-byte records")
        return dict(symbol=name, body=key)

    def edge(row, offset):
        obj, sec, _, _ = funcs[row["symbol"]]
        _, idx, _ = obj.relocations(sec)[offset]
        return obj.symbol(idx)

    def data_at(row, offset):
        obj, sec, _, _ = funcs[row["symbol"]]
        kind, idx, _ = obj.relocations(sec)[offset]
        _, _, dest, start, length = obj.syms[idx]
        require(kind == 2 and dest != 0, "expected local PC32")
        data = obj.section(dest)
        return obj, dest, data[start:start+length] if length else data

    def cases(row, offset):
        obj, sec, data = data_at(row, offset)
        rel = obj.relocations(sec)
        require(data == bytes(184) and sorted(rel) == list(range(0, 184, 4)), "table extent")
        require(all(t == 2 and obj.symbol(i) == row["symbol"] for t, i, _ in rel.values()),
                "table must refer back to owner")
        return [rel[pos][2] - pos for pos in sorted(rel)]

    def table(row, offset):
        obj, sec, data = data_at(row, offset)
        (pos, (t, idx, add)), = obj.relocations(sec).items()
        require(len(data) == 32 and (pos, t, add) == (24, 1, 0), "expected one method")
        return dict(raw=data.hex(), method=obj.symbol(idx))

    display = read(select("ConsensusError", "Display"))
    debug = read(select("$RF$T", "Debug", extent=3972))
    drop = read(select("ConsensusError", "drop_in_place"))
    display["cases"] = cases(display, 10)
    debug["cases"] = cases(debug, 25)
    display["template"] = data_at(display, 0x1ee)[2].hex()
    display["write"] = edge(display, 0x1f9)
    debug["names"] = [data_at(debug, off)[2].decode() for off in (0x19e, 0x1bb, 0x1e3, 0x1ff)]
    debug["tables"] = [table(debug, off) for off in (0x1c2, 0x1ea, 0x206)]
    debug["field"] = edge(debug, 0x1c9)
    drop["calls"] = [edge(drop, off) for off in (0x39, 0x59)]
    rows = dict(display=display, debug=debug, drop=drop)
    for role, off in (("validator", 0x1b1), ("current", 0x1c7), ("expected", 0x1db), ("bare_ip", 0x2f1)):
        rows[role] = read(edge(display, off))
    rows["validator_debug"] = read(debug["tables"][0]["method"])
    rows["direct"] = read(select("NodeIp", "Display"))
    rows["bare_ip"]["core"] = edge(rows["bare_ip"], 5)
    rows["expected"]["literals"] = [data_at(rows["expected"], k)[2].decode() for k in (0x2e, 0x61)]
    first = edge(rows["expected"], 0x9f)
    require(first == edge(rows["expected"], 0x114), "pretty and normal diverge")
    rows["inner"] = read(first)
    if directory.name != "bare":
        rows["node_debug"] = read(debug["tables"][1]["method"])
    for role, off in (("current", 0x16), ("direct", 0x13)):
        if role == "current" and directory.name == "bare":
            continue
        rows[role].update(ip=edge(rows[role], off), template=data_at(rows[role], off+19)[2].hex(),
                          write=edge(rows[role], off+30))
    for role, off in (("inner", 0x26), ("node_debug", 0x23)):
        if role not in rows:
            continue
        row = rows[role]
        row.update(literal=data_at(row, off)[2].decode(), ip=edge(row, off+75))
        require(row["ip"] == edge(row, off+188), "different Debug callbacks")
    rows["ip_debug"] = read(rows["inner"]["ip"])
    rows["ip_debug"]["core"] = edge(rows["ip_debug"], 5)
    core = rows["core"] = read(rows["bare_ip"]["core"])
    core["dots"] = [data_at(core, pos)[2].hex() for pos in (100, 221)]
    core["write"] = [edge(core, pos) for pos in (114, 231)]
    if directory.name == "bare":
        stub = rows["bare_debug"] = read(debug["tables"][1]["method"])
        stub["core"] = edge(stub, 2)
    return rows


def capture(directory):
    bank = {}
    modes = {mode: extract(directory / mode, bank) for mode in ("typed", "bare", "flat")}
    here = Path(__file__).resolve().parent
    sources = {name: digest((here / name).read_bytes()) for name in ("accounts.rs", "model.rs", "build.sh")}
    return dict(bodies=bank, modes=modes, sources=sources)

"""Follow six-slot anyhow dispatch tables, both trait returns and TypeId methods."""
import struct

from model41 import body, only, require, same, shape

SHARED = (24, 32, 48, 64, 72, 80)


def groups(v, row):
    common = row["groups"]["message"]
    pairs = {name: v.code(shape(common[name])) for name in ("cast", "borrow", "boxed")}
    for group in row["groups"].values():
        for name in pairs:
            same(shape(group[name]), shape(common[name]))
            body(group[name])
    borrowers = set(pairs["borrow"])
    boxed = set(pairs["boxed"]) | {a for a in v.held if v.extents[a] == 11}
    casts = set(pairs["cast"])
    routes = {}
    for slot, b in v.dynamic.items():
        if b not in borrowers:
            continue
        s = slot-8
        if v.dynamic.get(s+16) not in boxed or v.dynamic.get(s+24) not in casts:
            continue
        callbacks = [v.dynamic[s+i] for i in range(0, 48, 8)]
        require(all(x in v.extents for x in callbacks), "dispatch method")
        _, borrow, box, cast, _, backtrace = callbacks
        inner = v.memory_operand(borrow, 7)
        outer = None if box in v.held else v.memory_operand(box, 6)
        identity = v.edge(cast, 8, b"\x66\x0f\x74\x05")
        routes[s] = dict(borrow=borrow, box=box, cast=cast, backtrace=backtrace,
                         inner=inner, outer=outer, identity=identity)
    return routes


def trait(v, p, model):
    slots = sorted(map(int, model["slots"]))
    same(v.read(p, 88), bytes.fromhex(model["raw"]), "trait layout or pointer storage")
    same([off for off in range(0, 88, 8) if p+off in v.dynamic], slots, "trait RELATIVE fields")
    display = v.dynamic[p+40]
    same(v.read(p, 24), v.read(display, 24), "supertrait header")
    same(v.dynamic.get(p), v.dynamic.get(display))
    same(v.dynamic[p+32], v.dynamic[display+24])
    require(all(v.dynamic[p+i] in v.extents for i in slots if i != 40), "method extent")


def signature(v, base):
    return tuple(v.dynamic[base+i] for i in SHARED)


def identity(v, typ):
    return v.edge(typ, 6, b"\x0f\x10\x05")


def select_box(v, routes, t, model):
    # Find every candidate trait table exposing the compiled ErrorImpl<E> TypeId.
    expected = v.identity(model["type_id"])
    methods = {m for m in v.code(shape(model["type_id"])) if identity(v, m) == expected}
    choices = sorted(slot-56 for slot, value in v.dynamic.items() if value in methods)
    peers = [q["outer"] for q in routes.values() if q["backtrace"] == t["backtrace"] and q["outer"]]
    require(len(peers) >= 2, "missing local family")
    consensus = only(signature(v, p) for p in peers)
    result = only(a for a in choices if signature(v, a) == consensus)
    trait(v, result, model)
    return result, dict(choices=list(map(hex, choices)), boxed_peers=list(map(hex, sorted(peers))),
                        common_methods=list(map(hex, consensus)), expected_type=hex(expected))


def predict(v, row):
    models = row["groups"]
    casts = {v.identity(g["cast"]): name for name, g in models.items()}
    same(len(casts), 4)
    routes = groups(v, row)
    result, proof, descriptions = {}, {}, set()
    for table, path in sorted(routes.items()):
        tag = casts.get(path["identity"])
        ti = v.dynamic[path["inner"]+56]
        to = v.dynamic[path["outer"]+56] if path["outer"] else None
        selected = (path["box"] in v.held or ti in v.held or to in v.held)
        if not tag:
            require(not selected, "no matching downcast TypeId from this compiler build")
            continue
        g = models[tag]
        details = dict(tag=tag, dispatch=hex(table), cast=hex(path["cast"]), id=hex(path["identity"]),
                       inner=hex(path["inner"]), borrow=hex(path["borrow"]), box=hex(path["box"]))
        outer = path["outer"]
        if path["box"] in v.held:
            outer, details["choice"] = select_box(v, routes, path, g["outer"])
            result[path["box"]] = (g["boxed"], outer, tag+".boxed")
        details["outer"] = hex(outer)
        for part, address in (("inner", path["inner"]), ("outer", outer)):
            data = g[part]
            trait(v, address, data)
            typ = v.dynamic[address+56]
            child = data["type_id"]
            expected = v.identity(child)
            if typ in v.held:
                same(v.extents[typ], child["size"])
                require(typ not in result, "repeated TypeId selection")
                result[typ] = (child, expected, tag+"."+part)
            else:
                require(typ in v.code(shape(child)), "TypeId method")
                same(identity(v, typ), expected, "peer TypeId")
            desc = v.dynamic[address+64]
            if desc in v.held:
                descriptions.add((desc, typ, tag, part))
            details[part+"_id"] = [hex(typ), hex(expected)]
        proof[hex(table)] = details
    desc, _, tag, part = only(descriptions)
    model = models[tag][part]["description"]
    # Immediately preceding and following equal-layout descriptions bracket one 16-byte code slot.
    siblings = [desc-16, desc+16]
    require(all(a in v.code(shape(model)) for a in siblings), "description neighbors")
    address = only(v.memory_operand(s, 3) for s in siblings)
    same(v.read(address, 40), bytes.fromhex(model["literal"]))
    result[desc] = model, address, "description"
    return result, dict(candidate_tables=len(routes), typed=proof,
                        description=dict(neighbors=list(map(hex, siblings)), address=hex(address)))


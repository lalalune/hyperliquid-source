"""Two independent disconfirmations. No lookup into any intact subject."""
from collections import defaultdict
import gc
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
sys.path.insert(0, str(WI/"RE-009-i3910-wire40"))
from hold import FourHeld, SHA, places, require, sha
from alias import previous, transfer
from bindings import words


def hidden(fill):
    # FourHeld already omits the transaction conversion and its metadata.
    t = FourHeld(fill)
    data = bytearray(t.data)
    for a, n in [(0x5223620, 1205), (0x3151e90, 2066)]:
        sec = t.section(a)
        pos = a+sec["offset"]-sec["address"]
        data[pos:pos+n] = bytes([fill])*n
        t.spans[a] = n
        t.index.remove((a, t.fdes.pop(a)["fde"]))
        t.lengths[n].remove(a)
    t.data = bytes(data)
    t.saved.clear()
    return t


def normalized(t, a):
    raw = bytearray(t.body(a))
    for k in places(t, a):
        raw[k:k+4] = bytes(4)
    return bytes(raw)


def incoming(t, candidates):
    w = words(t, candidates)
    result = {}
    for pc in candidates:
        pairs = []
        for a, k in w[pc]:
            ref = t.external(a).get(k) if a else None
            if ref and ref[1] == pc:
                pairs.append([a, k])
        result[pc] = dict(words=w[pc], decoded=pairs)
    return result


def setters(t):
    _, prepared, _, info = previous(t)
    rows = transfer(t, prepared, info)
    # The five ordinary initializers are identified by signature field offset.
    typed = {}
    for row in rows:
        f = t.relative[places(t, row["hash_target"])[48]+32]
        typed[normalized(t, f)] = row["tag"]
    require(len(typed) == 5, "distinct signature positions")
    groups = defaultdict(list)
    pointers = info["candidate_sets"][info["relocations"][0]["object_symbol"]]
    require(len(pointers) == 47, "same initializer outline")
    for a in pointers:
        edges = places(t, a)
        table = edges[48]
        f = t.relative[table+32]
        tag = typed.get(normalized(t, f))
        if tag is not None:
            groups[edges[55]].append(dict(start=a, table=table, callback=f, tag=tag))
    orders = {}
    for addr, group in groups.items():
        if len(group) == 5:
            require(sorted(v["tag"] for v in group) == list(range(5)), "complete group")
            orders[addr] = {key: [v["tag"] for v in sorted(group, key=lambda v: v[key])]
                            for key in ("start", "table", "callback")}
    require(len(orders) == 4 and len(groups) == 5, "complete outside families")
    for key in ("start", "table", "callback"):
        require(len({tuple(v[key]) for v in orders.values()}) > 1, "rank kept")
    aliases = info["aliases"]
    tables = [places(t, a)[48] for a in aliases]
    refs = incoming(t, aliases+tables)
    require(len(aliases) == len(set(tables)) == 5 and
            not any(v in refs for v in t.relative.values()), "new relative user")
    for a, table in zip(aliases, tables):
        require(not refs[a]["words"] and refs[table]["decoded"] == [[a, 48]], "new reference")
    return dict(groups=groups, orders=orders, inbound=refs, fields_left=5)


def label(t, f):
    e = places(t, f)
    if len(t.body(f)) == 58 and 38 in e and b"bits of bin" in t.read(e[38], 16):
        return "binary", int.from_bytes(t.read(e[14], 8), "little")
    if len(t.body(f)) == 62 and 42 in e and b" byte h" in t.read(e[42], 16):
        width, = [i.operands[1].imm for i in t.disassemble(f, t.body(f))
                  if i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rsp], ")]
        return "hex", width*8


def visitors(t):
    obj = json.loads((WI/"RE-009-i3910-wave639/objects.json").read_bytes())
    methods = [m for k, m in obj["children"].items() if k.startswith("_ZN10serde_core2de7Visitor9visit_seq")]
    require(len(methods) == 2 and methods[0]["fields"] == methods[1]["fields"], "typed children")
    body, = {bytes.fromhex(m["unlinked"]) for m in methods}
    prefix = body[:13]  # Through the Unexpected variant store, before the reference fields.
    hits = defaultdict(list)
    for n in range(60, 276):
        for a in t.lengths[n]:
            if not t.body(a).startswith(prefix):
                continue
            ptr = [k for k in places(t, a).values()
                   if t.section(k)["name"] == ".data.rel.ro" and t.relative.get(k+24) in t.fdes]
            if len(ptr) != 1:
                continue
            vt, = ptr
            f = t.relative[vt+24]
            kind = label(t, f)
            if kind:
                hits[vt].append(a)
    require(len(hits) == 18 and {len(v) for v in hits.values()} == {2}, "visitor census")
    ins = incoming(t, [a for group in hits.values() for a in group])
    records = {}
    by_kind = defaultdict(list)
    for table, group in sorted(hits.items()):
        a, b = sorted(group)
        f = t.relative[table+24]
        fmt, width = label(t, f)
        require(places(t, a) == places(t, b) and normalized(t, a) == normalized(t, b), "distinct peers")
        left, right = ins[a]["decoded"], ins[b]["decoded"]
        direction = "?"
        if left or right:
            require(len(left) == len(right) == 1 and left[0][0] == right[0][0], "unpaired site")
            direction = "+" if left[0][1] < right[0][1] else "-"
        else:
            require(normalized(t, a) == body and width == 256 and fmt == "binary", "unseen peer")
        records[table] = dict(format=fmt, width=width, method=f, pair=[a, b],
                              normalized_sha256=sha(normalized(t, a)), bindings=places(t, a), sign=direction)
        by_kind[fmt+str(width)].append(direction)
    same = different = 0
    for width in ("64", "128", "256"):
        for h, b in zip(by_kind["hex"+width], by_kind["binary"+width], strict=True):
            if "?" in (h, b):
                continue
            same += int(h == b)
            different += int(h != b)
    require((same, different) == (4, 4), "inconsistent transfer")
    require(len(by_kind) == 6 and all(len(v) == 3 for v in by_kind.values()), "three groups per type")
    held_middle = [m == l for l, m, r in by_kind.values() if l == r and m != "?"]
    require(held_middle == [False]*4, "concordant outer groups")
    return dict(groups=records, incoming=ins, matrix=by_kind, matching=same, reversed=different,
                hold_middle=held_middle, fields_left=2)


def probe(fill):
    t = hidden(fill)
    result = dict(target_sha256=SHA, setters=setters(t), visitors=visitors(t))
    print("fill", hex(fill), "no external setter user, five aliases remain")
    for addr, order in sorted(result["setters"]["orders"].items()):
        print("  ", hex(addr), "function", order["start"], "table", order["table"], "callback", order["callback"])
    print("visitors, 18 pairs from 36 children, two fields remain")
    for family, signs in sorted(result["visitors"]["matrix"].items()):
        print("  ", family, *signs)
    return result


if __name__ == "__main__":
    for row in (HERE/"ORDERS.sha256").read_text().splitlines():
        value, path = row.split("  ")
        require(sha(Path(path).read_bytes()) == value, path)
    print("target", SHA)
    result = probe(0x90)
    gc.collect()
    require(result == probe(0xcc), "fill dependence")
    raw = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()
    if "--export" in sys.argv:
        (HERE/"orders.json").write_bytes(raw)
    require(raw == (HERE/"orders.json").read_bytes(), "negative evidence drift")
    print("orders.json", sha(raw))

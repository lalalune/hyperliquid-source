"""Challenge the outside graph and independently reconstruct the 22 Storage references."""
import csv
import struct

from predict import argument, candidates, match_tables, rel32
from outside import STARTS, N, WORK, View, check, one, sha, word


def equal(a, b):
    check(a == b, "inequality")


def reject(fn, label):
    try:
        fn()
    except (ValueError, KeyError):
        return
    raise ValueError("accepted "+label)


def inventory(v, wrappers, graph):
    rows = []
    for n in ("429", "446"):
        obj = wrappers[n]
        fields = [o for o, name, kind, _ in obj["fields"] if "EthereumTxEnvelope" in name and kind == 4]
        check(fields == [49, 353], "archive destructor offsets")
        for pc in candidates(v, obj):
            dest = one({argument(v, pc, off) for off in fields})
            if dest in STARTS:
                for off in fields:
                    call = pc+off-1
                    check(v.at(call, 1) == b"\xe8" and (pc, call) in map(tuple, graph["incoming"][hex(dest)]),
                          "archive caller decoding")
                    rows.append([pc, call, call+1, dest])
    check(len(rows) == 22 and len(set(row[0] for row in rows)) == 11, "Storage scope")
    return sorted(rows)


def export(rows):
    return ("start\tpc\tfield\ttarget\n"+"".join("\t".join(map(hex, r))+"\n" for r in rows)).encode()


def historical_check(rows):
    path = WORK/"RE-009-i3910-storage-integration/edges.tsv"
    with path.open() as f:
        old = [[int(r[k], 16) for k in ("start", "pc", "field", "target")]
               for r in csv.DictReader(f, delimiter="\t") if r["lane"] == "dependency" and
               r["mode"] == "branch" and r["instruction"] == "call" and
               r["target"] in {hex(p) for p in STARTS}]
    check(set(map(tuple, rows)) <= set(map(tuple, old)), "archived edge discrepancy")


def challenge(result, objects, wrappers):
    graph = result["graph"]
    view = View(0x66, objects["transaction"])
    for name, pc, size in view.omit:
        for a in (int(pc, 16), int(pc, 16)+size-1):
            reject(lambda: view.at(a, 1, name), "redaction fence")
    check([len(graph["templates"][tag]) for tag in ("4844", "7702", "vector", "timed", "transaction")] ==
          [15, 9, 8, 16, 2] and len(graph["users"]) == 13 and graph["diagnostics"] == 273,
          "changed outside population")
    labels = objects["diagnostic"]["labels"]
    shifted = [labels[0]+1]+labels[1:]
    reject(lambda: match_tables(view, shifted, STARTS), "shifted first switch label")
    # Rerun geometry for all four incoming table words independently. No target .text here.
    table_flips = 0
    for pc in STARTS:
        tab = graph["tables"][pc]
        off = tab-view.base[".rodata"]
        for j in range(4):
            view.parts[".rodata"][off+j*4] ^= 1
            reject(lambda: match_tables(view, labels, (pc,)), "corrupt switch")
            view.parts[".rodata"][off+j*4] ^= 1
            table_flips += 1
        candidates_by_route = {tuple(one({d for _, d in graph["users"][hex(link["owner"])][key]})
                                     for key in ("4844", "7702", "message", "location"))
                               for link in graph["route"][pc]}
        from_calls = one(candidates_by_route)
        equal(from_calls, graph["following"][pc])
        reject(lambda: equal(from_calls, graph["following"][next(p for p in STARTS if p != pc)]),
               "crossed families")
    return inventory(view, wrappers, graph), table_flips


def alternatives(result, plan, target, raw):
    g = result["graph"]
    opts = {"table": sorted(g["tables"].values()), "4844": g["templates"]["4844"],
            "7702": g["templates"]["7702"], "message": g["messages"], "location": g["locations"]}
    output = []
    for role, addresses in opts.items():
        for changed in addresses:
            if changed == plan["choices"][role]:
                continue
            tmp = bytearray(raw)
            for edge in plan["fields"]:
                dest = changed if role == edge["key"] else edge["to"]
                rel32(tmp, plan["start"], edge["offset"], dest)
            reject(lambda: equal(tmp, target), "wrong "+role)
            output.append([role, hex(changed), sum(x == y for x, y in zip(tmp, target, strict=True))])
    return output


def flips(test, target, bits):
    equal(test, target)
    for i in range(len(test)):
        for bit in range(bits):
            bad = bytearray(test)
            bad[i] ^= 1 << bit
            reject(lambda: equal(bad, target), "mutation")
    return len(test)*bits

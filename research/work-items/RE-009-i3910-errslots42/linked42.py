"""An independent two-CGU I/O control. These results are not input to the placement pass."""
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

from capture42 import capture, one
from predict42 import (HERE, check, displacements, edge, encode, frame_delta, inputs,
                       link, raw, role, sha, u)


def graph(path, m):
    data = path.read_bytes()
    secs = {s["name"]: s for s in u.sections(data)}
    # Gold uses SHT_X86_64_UNWIND for .eh_frame. No linked frame parsing or section changes.
    image = SimpleNamespace(secs=secs, data=data)
    symbols = list(u.Image._symtab(image, ".symtab", ".strtab"))
    dyn = secs[".rela.dyn"]
    relocations = struct.iter_unpack("<QQq", data[dyn["offset"]:dyn["offset"]+dyn["size"]])
    rel = {address: value for address, info, value in relocations if info == 8}
    text = secs[".text"]
    placed = {}

    def walk(label, model, pos=None):
        options = {a for name, kind, a in symbols if kind == 2 and a and name in model["names"]}
        addr = one(options) if pos is None else pos
        check(addr in options, label + " linked symbol")
        start = addr - text["address"]
        check(0 <= start and start+model["size"] <= text["size"], "static function range")
        off = text["offset"]+start
        code = data[off:off+model["size"]]
        check(not displacements(code, model), label+" linked compiler bytes")
        references = {f["offset"]: edge(addr, code, f) for f in model["fields"]}
        placed[label] = dict(address=hex(addr), sha256=sha(code), size=len(code),
                             targets={hex(k): hex(v) for k, v in references.items()})
        return addr, references

    hold, selectors = walk("hold", m["hold"])
    new, init = walk("new", m["convert"], selectors[3])
    ctor, ctor_refs = walk("construct", m["construct"], init[63])
    table = ctor_refs[8]
    methods = [walk(name, model, rel[table+8*i]) for i, (name, model) in enumerate(
        zip(("drop", "borrow", "boxed", "cast", "front", "trace"), m["methods"], strict=True))]
    _, root = methods[0]
    inner, outer = methods[1][1][7], methods[2][1][6]
    cleanup, releases = walk("cleanup", m["cleanup"], rel[outer])
    helper, lazy = walk("helper", m["helper"], root[18])
    keep, escape = walk("keep", m["keep"])
    p, _ = walk("payload", m["payload"], root[27])
    q, _ = walk("exceptional", m["exceptional"], releases[37])
    check(cleanup == ctor_refs[128] == rel[rel[outer+40]], "linked outer drop")
    check(helper == methods[4][1][18] == releases[18], "linked lazy")
    check(root[27] == root[62] == escape[3] == p, "linked owner calls")
    check(releases[37] == releases[52] == init[82] == rel[inner] == rel[rel[inner+40]] == q,
          "linked inner and cleanup")
    check((p == q) == (path.name == "gold-all.so"), "linked folding decision " + path.name)
    return dict(sha256=sha(data), table=hex(table), inner=hex(inner), outer=hex(outer),
                object_and_cleanup_share_payload=p == q, functions=placed)


def capture_links(path):
    m = json.loads(encode(capture(path, io=True)))
    result = {}
    for linker in ("lld", "gold"):
        for icf in ("none", "safe", "all"):
            name = linker + "-" + icf + ".so"
            result[name] = graph(path/name, m)
    return dict(compiler=m, links=result)


def check_payload(report):
    # Replay after reveal. This follow-up tests the compiler explanation only.
    plan = json.loads((HERE/"prediction.json").read_bytes())
    r = one(x for x in plan["records"] if x["primary"] and x["profile"] == "io")
    m = report["compiler"]
    old = inputs()[0]["io"]
    for k in ("inner", "outer"):
        check(old[k]["type_id"]["literal"] == m[k]["type_id"]["literal"]
              and old[k]["layout"] == m[k]["layout"], "new probe identity")
    check(old["methods"][3]["literal"] == m["methods"][3]["literal"], "new probe downcast")
    check([k for k, v in report["links"].items() if v["object_and_cleanup_share_payload"]] == ["gold-all.so"],
          "gold and lld controls")
    start = int(r["root"], 16)
    child = int(r["io_payload"]["start"], 16)
    check(raw(m["payload"]) == raw(m["exceptional"]), "two equal typed ET_REL payloads")
    t = u.load_target()
    roles = {role(f): f["witnesses"] for f in r["fields"]}
    comparisons = {}
    sibling = [("construct", m["construct"]), ("cleanup", m["cleanup"]), ("helper", m["helper"])]
    sibling += list(zip(("borrow", "boxed", "cast", "front", "trace"), m["methods"][1:], strict=True))
    for key, model in sibling:
        addr = int(r["siblings"][key]["address"], 16)
        n = t.fdes[addr]["end"]-addr
        check(n == model["size"] and not displacements(t.body(addr, n), model), "same build sibling "+key)
        comparisons[key] = dict(address=hex(addr), size=n, masked_bytes=4*len(model["fields"]),
                                compiler_sha256=model["sha256"], frame=frame_delta(t, addr, model))
    for key, addr, model in (("owner", start, m["methods"][0]), ("payload", child, m["payload"]),
                             ("exceptional", child, m["exceptional"])):
        actual = t.body(addr, t.fdes[addr]["end"]-addr)
        candidate, fields = link(addr, model, roles)
        check(candidate == actual, "body with previous independent symbol placements")
        delta = frame_delta(t, addr, model)
        check(set(delta["differences"]) == {"fde", "lsda_va", "cie_va"}, "payload unwind")
        comparisons[key] = dict(address=hex(addr), size=len(actual), masked_bytes=0,
                                sha256=sha(actual), compiler_sha256=model["sha256"], frame=delta,
                                destinations=[f["destination"] for f in fields])
    # This path agrees with table cleanup even for the two mismatched held-out roots.
    convert = m["convert"]
    candidates = [at for at, fde in t.fdes.items() if fde["end"]-at == convert["size"]
                  and not displacements(t.body(at, convert["size"]), convert)]
    for probe in plan["records"]:
        if probe["profile"] != "io":
            continue
        construct = int(probe["siblings"]["construct"]["address"], 16)
        entry = one(pos for pos in candidates if edge(pos, t.body(pos, convert["size"]),
                                                      convert["fields"][1]) == construct)
        target = edge(entry, t.body(entry, convert["size"]), convert["fields"][2])
        check(hex(target) == probe["io_payload"]["start"], "conversion cleanup target")
        print("I/O new", hex(entry), "construct", hex(construct), "failure drop", hex(target))
    print("PASS supplementary I/O 101+209, one O3 thin two-unit probe, no added registrations")
    for name, row in sorted(report["links"].items()):
        print(name, row["functions"]["payload"]["address"], row["functions"]["exceptional"]["address"])
    return comparisons


if __name__ == "__main__":
    if len(sys.argv) == 3:
        result = capture_links(Path(sys.argv[1]))
        result["comparisons"] = check_payload(result)
        Path(sys.argv[2]).write_bytes(encode(result))
    else:
        result = json.loads((HERE/"linked.json").read_bytes())
        check(result["comparisons"] == check_payload(result), "supplementary capture drift")
    print("linked.json", sha(encode(result)))


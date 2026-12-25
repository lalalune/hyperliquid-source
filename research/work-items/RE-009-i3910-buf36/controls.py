"""Challenge hidden inputs, outside observations, and post-link responses."""
import csv

from predict import errors, link, predecessors, runtime, witnesses, wrappers, corroborate
from outside import STARTS, WORK, View, check, one


def equal(a, b):
    check(a == b, "inequality")


def reject(fn, label):
    try:
        fn()
    except (ValueError, KeyError):
        return
    raise ValueError("accepted "+label)


def storage(rows):
    with (WORK/"RE-009-i3910-storage-integration/edges.tsv").open() as f:
        historical = [[int(r[k], 16) for k in ("start", "pc", "field", "target")]
                      for r in csv.DictReader(f, delimiter="\t") if r["lane"] == "dependency" and
                      r["mode"] == "branch" and r["instruction"] == "call" and
                      r["target"] in {hex(p) for p in STARTS}]
    equal(sorted(historical), rows)
    return ("start\tpc\tfield\ttarget\n"+"".join("\t".join(map(hex, r))+"\n" for r in rows)).encode()


def challenge(objects, result):
    v = View(0xaa, objects)
    graph = result["graph"]
    for sec, address, n in v.omit:
        for site in (int(address, 16), int(address, 16)+n-1):
            reject(lambda: v.at(site, 1, sec), "hidden read")
    for w, at, off, _ in graph["wrappers"]:
        i = off-v.base[".text"]
        v.parts[".text"][i] ^= 1
        reject(lambda: wrappers(v), "wrong wrapper")
        v.parts[".text"][i] ^= 1
    rt = runtime(v)
    for writer in graph["writers"]:
        i = writer+265-v.base[".text"]
        v.parts[".text"][i] ^= 1
        reject(lambda: witnesses(v, rt), "different slice failure")
        v.parts[".text"][i] ^= 1
    for dest in {r["Error"] for r in graph["selected"].values()}:
        helper = objects[str(graph["helpers"][dest])]
        i = helper["fields"][0][0]+dest-v.base[".text"]
        v.parts[".text"][i] ^= 1
        reject(lambda: errors(v, objects, rt), "misplaced Error deallocator")
        v.parts[".text"][i] ^= 1
    unused = [k for k, values in graph["messages"].items() if not values]
    slots = [k+one(graph["paired"][k])[0] for k in unused]
    a, b = slots
    v.dyn[a], v.dyn[b] = v.dyn[b], v.dyn[a]
    reject(lambda: corroborate(v, unused, graph["helpers"]), "swapped local message anchors")
    v.dyn[a], v.dyn[b] = v.dyn[b], v.dyn[a]
    for k in unused:
        d = one(graph["paired"][k])[0]
        val = v.dyn.pop(k+d)
        reject(lambda: equal(predecessors(v, unused, graph["helpers"])[k], graph["paired"][k]),
               "missing predecessor")
        v.dyn[k+d] = val
    return dict(boundary_reads=len(v.omit)*2, wrong_wrapper=len(graph["wrappers"]),
                crossed_descriptors=1, missing_predecessor=len(unused), wrong_slice=2, error_dealloc=4)


def alternatives(result, plan, obj, code):
    g = result["graph"]
    opts = {"Error": sorted(g["helpers"]), "WriteZero": sorted(g["messages"]), "index.rs": g["indices"]}
    output = []
    for role, candidates in opts.items():
        for changed in candidates:
            if changed == plan["choices"][role]:
                continue
            trial = link(obj, plan["start"], [changed if e["key"] == role else e["to"] for e in plan["fields"]])
            reject(lambda: equal(trial, code), "different "+role)
            output.append([role, hex(changed), sum(x == y for x, y in zip(trial, code, strict=True))])
    for i in range(len(plan["fields"])):
        for d in (-1, 1):
            addrs = [e["to"] for e in plan["fields"]]
            addrs[i] += d
            reject(lambda: equal(link(obj, plan["start"], addrs), code), "off-by-one address")
    return output


def flips(test, target, bits):
    equal(test, target)
    for i in range(len(test)):
        for bit in range(bits):
            bad = bytearray(test)
            bad[i] ^= 1 << bit
            reject(lambda: equal(bad, target), "mutation")
    return len(test)*bits

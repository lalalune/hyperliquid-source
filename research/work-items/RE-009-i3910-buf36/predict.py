"""Derive all references from disjoint callers, helper signatures, constants and loader data."""
from collections import defaultdict
from pathlib import Path
import json
import struct
import sys

from outside import View, WORK, STARTS, DIGEST, TARGET, check, one, sha, word, at_target, call_sites
from outside import instructions

# Linked runtime signatures from RE-009-i3910-value-drops/helpers.py.
RUNTIME = {
    "_rjem_sdallocx": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "panic_in_cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "rust_eh_personality": ("RE-002-node115-std-vtable-link", 4788, 1439),
}


def runtime(v):
    answer = {}
    for token, (item, off, size) in RUNTIME.items():
        raw = (WORK/item/"linked-code.bin").read_bytes()[off:off+size]
        text = v.parts[".text"]
        i = text.index(raw)
        pc = v.base[".text"]+i
        check(len(raw) == size and text.find(raw, i+1) < 0 and v.sizes[pc] == size, "runtime signature")
        slot = one(k for k, d in v.dyn.items() if d == pc)
        check((slot in v.got) == (token != "rust_eh_personality"), "relative slot type")
        answer[token] = dict(va=pc, slot=slot, sha256=sha(raw), size=size)
    stub, slot = one(v.plt.items())
    answer["_Unwind_Resume"] = dict(va=stub, slot=slot)
    return answer


def candidates(v, obj):
    return v.matches(bytes.fromhex(obj["body"]), [r[0] for r in obj["fields"]])


def argument(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)



def link(obj, pc, addresses):
    body = bytearray.fromhex(obj["body"])
    check(len(addresses) == len(obj["fields"]), "placement arity")
    for (off, _, _, add), addr in zip(obj["fields"], addresses, strict=True):
        check(add == -4 and body[off:off+4] == bytes(4), "nonzero compiler field")
        struct.pack_into("<i", body, off, addr+add-pc-off)
    return bytes(body)


def import_map(v):
    return {s: one(k for k, t in v.imports.items() if t == s and k in v.got)
            for s in ("__errno_location", "memmove", "write")}


def wrappers(v):
    saved = json.loads((WORK/"RE-009-i3910-route-drops/writer.json").read_bytes())
    found = []
    for k in ("103", "370"):
        obj = saved[k]
        off = one(o for o, kind, a, name, _ in obj["fields"]
                  if kind == 4 and a == -4 and "_ZN90_" in name and "BufWriter" in name)
        for caller in candidates(v, obj):
            dest = argument(v, caller, off)
            if dest in STARTS:
                check(v.at(caller+off-1, 1) == b"\xe8", "wrapper instruction")
                found.append([caller, caller+off-1, caller+off, dest])
    check(len(found) == len({row[0] for row in found}) == 29, "Storage call count")
    return sorted(found)


def witnesses(v, rt):
    # Only the compiler and its RELA list for an outside specialization are needed.
    info = json.loads((WORK/"RE-009-i3910-upper-root-drops/census.json").read_bytes())
    source = one(r["source"] for r in info["records"] if "BufWriter" in r["source"]["symbol"])
    obj = bytearray.fromhex(source["raw"])
    rel = source["fields"]
    for f in rel:
        i = f["offset"]
        obj[i:i+4] = bytes(4)
    check(len(obj) == 348 and len(rel) == 14, "other specialization")
    hits = v.matches(obj, [f["offset"] for f in rel])
    exact = {}
    for pc in hits:
        record = defaultdict(set)
        for f in rel:
            role = "Error" if "io..error" in f["name"] else f["name"]
            record[role].add(argument(v, pc, f["offset"]))
        exact[pc] = {name: one(vals) for name, vals in record.items()}
    check(len(exact) == 2, "two external writer drops")
    common = {}
    for name in exact[hits[0]]:
        if name not in ("Error", "WriteZero"):
            common[name] = one({v[name] for v in exact.values()})
    check(common["memmove"] == import_map(v)["memmove"] and
          common["_Unwind_Resume"] == rt["_Unwind_Resume"]["va"] and
          common["panic_in_cleanup"] == rt["panic_in_cleanup"]["slot"], "common runtime")
    for token, n in (("BufGuard", 81), ("slice_index_fail", 200)):
        slot = common[token]
        check(slot in v.got and v.sizes[v.dyn[slot]] == n and
              one(k for k in v.got if v.dyn.get(k) == v.dyn[slot]) == slot, "unique compiler helper")
        rt[token] = dict(slot=slot, va=v.dyn[slot], size=n, sha256=sha(v.at(v.dyn[slot], n)))
    return exact, common


def constants(v):
    phrase = b"failed to write the buffered data"
    strings = set(v.literal(phrase))
    zero = struct.pack("<QQQ", 0, len(phrase), 23)
    messages = sorted(p for p, t in v.dyn.items() if t in strings and v.at(p, len(zero), ".data.rel.ro") == zero)
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/"
    loc = v.locations(path+b"std/src/io/buffered/bufwriter.rs", 211, 29)
    idx = v.locations(path+b"core/src/slice/index.rs", 1020, 51)
    check(len(strings) == len(messages) == 10 and len(idx) == 14 and len(loc) == 1, "constant census")
    return messages, one(loc), idx


def errors(v, objects, rt):
    out = {}
    for k, count in (("206", 77), ("207", 0), ("209", 34)):
        obj = objects[k]
        hits = candidates(v, obj)
        check(len(hits) == count and "io..error..Error" in obj["symbol"], "helper census")
        addrs = [rt[s]["slot" if kind == 9 else "va"] for _, s, kind, _ in obj["fields"]]
        for hit in hits:
            check(link(obj, hit, addrs) == v.at(hit, int(k)), "external helper operand")
            out[hit] = int(k)
    return out


def unique_min(key, pairs):
    best = min(key(p) for p in pairs)
    return one([p for p in pairs if key(p) == best])


def local_error(v, sites, pc, frame):
    pairs = [pair for pair in sites if pair[0] != pc]
    a = unique_min(lambda p: abs(p[0]-pc), pairs)
    b = unique_min(lambda p: abs(v.starts[p[0]]-frame), pairs)
    return a, b


def error_sites(v, refs, helpers):
    sites = {206: set(), 209: set()}
    for p, size in helpers.items():
        for caller, at in refs[p]:
            if v.at(at, 1) in (b"\xe8", b"\xe9"):
                sites[size].add((caller, p))
    calibration = {}
    for size, values in sites.items():
        stats = dict(single=0, disagree=0, correct=0, wrong=0)
        by_caller = defaultdict(list)
        for p in values:
            by_caller[p[0]].append(p)
        code = sorted(by_caller)
        frames = sorted(by_caller, key=v.starts.get)
        x = {p: i for i, p in enumerate(code)}
        y = {p: i for i, p in enumerate(frames)}
        for caller, dest in values:
            stats["single"] += 1
            try:
                i, j = x[caller], y[caller]
                neighbors = code[max(0, i-1):i+2]+frames[max(0, j-1):j+2]
                linked = [p for addr in set(neighbors) for p in by_caller[addr]]
                a, b = local_error(v, linked, caller, v.starts[caller])
            except ValueError:
                stats["disagree"] += 1
                continue
            if a[1] != b[1]:
                stats["disagree"] += 1
            else:
                stats["correct" if a[1] == dest else "wrong"] += 1
        calibration[str(size)] = stats
    return sites, calibration


def predecessors(v, messages, helpers):
    # Search the three 24-byte entries on each side for a relocation to the
    # function directly before an Error destructor in the aligned text index.
    prev = {}
    for helper in helpers:
        p = v.ordered[v.ordered.index(helper)-1]
        if (p+v.sizes[p]+15)&~15 == helper:
            prev[p] = helper
    result = {}
    for m in messages:
        near = []
        for delta in range(-72, 80, 8):
            ptr = v.dyn.get(m+delta)
            if ptr in prev:
                near.append([delta, ptr, prev[ptr]])
        if near:
            result[m] = near
    return result


def corroborate(v, messages, helpers):
    # Wider check. A second loader record must refer to one of the three
    # functions immediately before the same helper, in either direction.
    reverse = {}
    for pc in helpers:
        pos = v.ordered.index(pc)
        for p in v.ordered[pos-3:pos]:
            reverse.setdefault(p, set()).add(pc)
    corroborated = {}
    for m in messages:
        records = [[delta, v.dyn[m+delta], one(reverse[v.dyn[m+delta]])]
                   for delta in range(-192, 200, 8) if v.dyn.get(m+delta) in reverse]
        check(len(records) >= 2 and len({d for _, _, d in records}) == 1, "unconfirmed helper neighborhood")
        corroborated[m] = records
    return corroborated


def infer(v, objects, rt):
    exterior, common = witnesses(v, rt)
    messages, location, indices = constants(v)
    helpers = errors(v, objects, rt)
    refs = v.incoming(messages+[location]+indices+list(helpers)+list(STARTS))
    incoming = {hex(pc): refs[pc] for pc in STARTS}
    storage = wrappers(v)
    for w, at, _, dest in storage:
        check((w, at) in refs[dest], "direct edge absent")
    chosen_index = one(i for i in indices if set(p for p, _ in refs[location]) <= set(p for p, _ in refs[i]))
    check(len(refs[location]) == 9 and location == common["bufwriter.rs"] and
          chosen_index == common["index.rs"], "shared panic locations")
    paired = predecessors(v, messages, helpers)
    sites, calibration = error_sites(v, refs, helpers)
    # Positive controls on each visible instance of this same data association.
    for m, rows in paired.items():
        if refs[m]:
            func = one({p for p, _ in refs[m]})
            helper = one({d for _, _, d in rows})
            check((func, helper) in sites[helpers[helper]], "visible neighboring helper")
    absent = sorted(m for m in messages if not refs[m])
    check(len(absent) == 2 and len(paired) == 4 and set(absent) <= set(paired), "unused diagnostic slots")
    nearby = corroborate(v, absent, helpers)
    unresolved = {m: one({d for _, _, d in paired[m]+nearby[m]}) for m in absent}
    # Independent order and ABI check on the one outside copy. The nearest
    # helper itself is different here, so nearest helper is an invalid rule.
    control = one(candidates(v, objects["442"]))
    check(not candidates(v, objects["482"]), "unexpected outside large writer")
    a, b = local_error(v, sites[206], control, v.starts[control])
    check(a == b and (control, a[1]) in sites[206] and
          min(sites[206], key=lambda row: abs(row[1]-control))[1] != a[1], "outside helper prediction")
    control_outcome = a
    facts = {}
    for pc in STARTS:
        info = v.layout[pc]
        n = info["size"]
        size = 209 if n == 482 else 206
        a, b = local_error(v, sites[size], pc, info["frame"])
        check(a == b, "nearest independent callers disagree")
        caller, dest = a
        if n == 482:
            # Check same adjacency in both aligned text and neighboring FDE order.
            adj = one(k for k in exterior if v.starts[k] in info["neighbors"] and
                      ((k+348+15)&~15 == pc or (pc+n+15)&~15 == k))
            check(caller == adj and dest == exterior[adj]["Error"], "adjacent writer disagreement")
            message = exterior[adj]["WriteZero"]
            check([p for p, _ in refs[message]] == [adj], "writer message alias")
        else:
            message = one(m for m, child in unresolved.items() if child == dest)
        facts[pc] = dict(Error=dest, WriteZero=message, caller=caller,
                         caller_frame=v.starts[caller], error_frame=v.starts[dest])
    check(len({f["Error"] for f in facts.values()}) == len({f["WriteZero"] for f in facts.values()}) == 4,
          "crossed writer families")
    census = dict(writers=exterior, common=common, incoming=incoming, wrappers=storage,
                  helpers=helpers, calibration=calibration, visible_short=[control, control_outcome],
                  messages={m: refs[m] for m in messages}, paired=paired, corroboration=nearby, indices=indices,
                  visible_location=refs[location], visible_index=refs[chosen_index], selected=facts)
    return facts, census



def frames(v, obj, rt, code, pc):
    layout = v.layout[pc]
    sites = call_sites(bytes.fromhex(obj["lsda"]), code)
    f, cie, table = (layout[k] for k in ("frame", "cie", "lsda"))
    cf = bytearray.fromhex(obj["cie"])
    check(cf[19:23] == bytes(4), "CIE reference")
    struct.pack_into("<i", cf, 19, rt["rust_eh_personality"]["slot"]-cie-19)
    check(v.at(cie, len(cf), ".eh_frame") == cf, "external personality/CIE")
    ff = bytearray.fromhex(obj["fde"])
    check(ff[8:12] == bytes(4) and word(ff, 12) == layout["size"] and
          ff[16:21] == b"\x04"+bytes(4), "FDE geometry")
    # Only DW_CFA_nop padding at the end may change.
    length = layout["frame_size"]
    check(len(ff)-4 <= length <= len(ff)+4 and not any(ff[length:]), "nontrivial CFI change")
    ff = (ff+bytes(4))[:length]
    struct.pack_into("<IIi", ff, 0, length-4, f+4-cie, pc-f-8)
    struct.pack_into("<i", ff, 17, table-f-17)
    base = v.base[".eh_frame_hdr"]
    row = struct.pack("<ii", pc-base, f-base)
    return dict(**layout, search_hex=row.hex(), fde_hex=ff.hex(), lsda_hex=obj["lsda"],
                cie_hex=cf.hex(), call_sites=sites)


def field_keys(obj, code):
    fields = []
    names = {o: name for o, name, _, _ in obj["fields"]}
    data = [name for _, name, k, _ in obj["fields"] if k == 2]
    check(len(set(data)) == 3 and data[0] == data[1] and data[3] == data[4], "constant pattern")
    roles = dict(zip((data[0], data[2], data[3]), ("WriteZero", "bufwriter.rs", "index.rs"), strict=True))
    for key in ("slice_index_fail", "panic_in_cleanup", "BufGuard", "Error"):
        roles[one({s for s in names.values() if key in s})] = key
    for key in ("write", "memmove", "__errno_location", "_Unwind_Resume"):
        roles[key] = key
    ins = {i.address+i.size-4: i for i in code if i.size >= 5}
    for off, name, kind, add in obj["fields"]:
        key = roles[name]
        i = ins[off]
        check(add == -4 and ((kind == 2 and i.mnemonic == "lea" and "rip" in i.op_str) or
              (kind == 4 and i.mnemonic in ("call", "jmp") and i.bytes[0] in (0xe8, 0xe9)) or
              (kind == 9 and i.mnemonic in ("mov", "call") and "rip" in i.op_str)),
              "instruction field type")
        fields.append(dict(offset=off, kind=kind, key=key, instruction=i.address, mnemonic=i.mnemonic))
    check(len(fields) == len(names) == 17, "unexpected compiler fields")
    return fields


def predict(v, objects):
    rt = runtime(v)
    selected, graph = infer(v, objects, rt)
    known = dict(import_map(v))
    for k in ("slice_index_fail", "BufGuard", "panic_in_cleanup", "_Unwind_Resume", "bufwriter.rs", "index.rs"):
        known[k] = graph["common"][k]
    plans = {}
    for pc in STARTS:
        obj = objects[str(v.layout[pc]["size"])]
        code = instructions(bytes.fromhex(obj["body"]), 0)
        fields = field_keys(obj, code)
        choices = dict(known)
        for k in ("Error", "WriteZero"):
            choices[k] = selected[pc][k]
        pred = link(obj, pc, [choices[r["key"]] for r in fields])
        for r in fields:
            r.update(to=choices[r["key"]], displacement=word(pred, r["offset"]))
            check(at_target(pred, pc, r["offset"]) == r["to"], "link arithmetic")
        plans[hex(pc)] = dict(start=pc, choices=choices, fields=fields, placed=pred.hex(),
                              sha256=sha(pred), metadata=frames(v, obj, rt, code, pc))
    return dict(target=DIGEST, hidden=v.omit, runtime=rt, graph=graph, plans=plans)


def run(objects):
    check(sha(TARGET.read_bytes()) == DIGEST, "Linux #115 digest")
    result = None
    for fill in (0x55, 0xcc):
        view = View(fill, objects)
        test = predict(view, objects)
        check(result is None or result == test, "projection dependent")
        result = test
        del view
    return result


if __name__ == "__main__":
    res = run(json.loads(Path(sys.argv[1]).read_bytes()))
    print("PASS two masked projections", res["target"])
    for key, r in res["plans"].items():
        print(key, r["sha256"], {k: hex(x) for k, x in r["choices"].items()})
    Path(sys.argv[2]).write_text(json.dumps(res, indent=2)+"\n")


"""Derive all references from disjoint callers, helper signatures, constants and loader data."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import json
import struct
import sys

from outside import View, WORK, STARTS, N, DIGEST, TARGET, check, one, sha, word, at_target, call_sites
from outside import instructions

# Linked runtime signatures from RE-009-i3910-value-drops/helpers.py.
RUNTIME = {
    "_rjem_sdallocx": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "panic_in_cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "panic_fmt": ("RE-002-node115-sysroot-call-link", 3322, 44),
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


def rel32(raw, start, off, address):
    check(raw[off:off+4] == bytes(4), "nonzero placeholder")
    raw[off:off+4] = struct.pack("<i", address-start-off-4)


def match_tables(v, labels, roots):
    # The four PC32 words in .rodata are incoming references. No subject LEA is used.
    tables = defaultdict(list)
    base, ro = v.base[".rodata"], v.parts[".rodata"]
    for j, (first,) in enumerate(struct.iter_unpack("<i", ro)):
        addr = base+4*j
        owner = addr+first-labels[0]
        if owner in roots and all(addr+word(ro, 4*(j+i)) == owner+label for i, label in enumerate(labels)):
            tables[owner].append(addr)
    return {pc: one(tables[pc]) for pc in roots}


def census(v, objects, rt):
    groups = {key: candidates(v, objects[key]) for key in ("4844", "7702", "vector", "timed", "transaction")}
    for key in ("4844", "7702"):
        for pc in groups[key]:
            check(all(argument(v, pc, r[0]) == rt["_rjem_sdallocx"]["slot"] for r in objects[key]["fields"]),
                  "payload deallocation ABI")
    diag = objects["diagnostic"]
    messages = v.literal(bytes.fromhex(diag["message"]))
    locations = sorted(v.locations(diag["path"].encode(), diag["line"], diag["column"]))
    check(len(messages) == len(locations) == 36, "Once copies")
    roots = list(STARTS)+groups["transaction"]
    targets = dict(groups, message=messages, location=locations, root=roots)
    xrefs = v.incoming({p for items in targets.values() for p in items})
    uses = defaultdict(lambda: defaultdict(list))
    for key, values in targets.items():
        if key == "transaction":
            continue
        for to in values:
            for pc, addr in xrefs[to]:
                lead = v.at(addr, 2)
                if key in ("location", "message"):
                    check(lead[1] == 0x8d, "not a RIP LEA")
                elif lead[0] not in (0xe8, 0xe9):
                    continue
                uses[pc][key].append([addr, to])
    for m, l in zip(messages, locations, strict=True):
        check(xrefs[m] and [(pc, addr+7) for pc, addr in xrefs[m]] == xrefs[l], "diagnostic pair")
    check(all(xrefs[a][-1][1] < xrefs[b][0][1] for a, b in zip(messages, messages[1:])), "diagnostic order")
    # Collect every function naming BOTH payload destructor shapes and BOTH Once constants.
    needed = ("4844", "7702", "message", "location")
    witnesses = {pc: {k: links[k] for k in needed} for pc, links in uses.items() if all(k in links for k in needed)}
    families = {}
    for pc, record in witnesses.items():
        family = tuple(one({d for _, d in record[k]}) for k in needed)
        families[pc] = family
    # A vector is admissible only if both PLT32 calls name the same complete dispatcher.
    bridge = {}
    for key in ("vector", "timed"):
        edges = [o for o, sym, kind, _ in objects[key]["fields"]
                 if kind == 4 and sym == objects["transaction"]["symbol"]]
        check(edges == [49, 145], "compiler normal/unwind pair")
        for pc in groups[key]:
            q = one({argument(v, pc, off) for off in edges})
            if q in roots:
                check([at for at, dest in uses[pc]["root"] if dest == q] ==
                      [pc+o-1 for o in edges], "vector decoding")
                bridge[pc] = q
    # Nothing in this join compares address distances or reads the root operands.
    assignment = defaultdict(list)
    for pc in sorted(witnesses):
        for addr, q in uses[pc]["root"]:
            assignment[q].append(dict(owner=pc, call=addr, via=None))
        for key in ("vector", "timed"):
            for addr, q in uses[pc][key]:
                if q in bridge:
                    assignment[bridge[q]].append(dict(owner=pc, call=addr, via=q))
    bindings = {root: one({families[e["owner"]] for e in assignment[root]}) for root in STARTS}
    # Independent check without using the route to a hidden root. A different
    # family association by the first-following message would reject the result.
    tables = match_tables(v, diag["labels"], roots)
    following = {}
    for root, table in tables.items():
        rank = bisect_right(messages, table)
        pair = (messages[rank], locations[rank])
        check(table+16 <= messages[rank], "diagnostic after table")
        family = one({row for row in families.values() if row[2:] == pair})
        following[root] = family
        if root in STARTS:
            check(family == bindings[root], "caller and table associations disagree")
        else:
            check(family == families[root] and argument(v, root, 28) == table, "exterior dispatcher")
    bound = {pc: dict(zip(needed, row, strict=True), table=tables[pc]) for pc, row in bindings.items()}
    return bound, dict(templates=groups, messages=messages, locations=locations, tables=tables, bridges=bridge,
                       incoming={hex(pc): xrefs[pc] for pc in STARTS},
                       users={hex(pc): e for pc, e in witnesses.items()}, external_groups=len(set(families.values())),
                       diagnostics=sum(len(xrefs[m]) for m in messages), route=dict(assignment), following=following)


def frames(v, root, rt, code):
    sites = call_sites(bytes.fromhex(root["lsda"]), code)
    results = {}
    for pc, layout in v.layout.items():
        f, cie, table = (layout[k] for k in ("frame", "cie", "lsda"))
        cf = bytearray.fromhex(root["cie"])
        check(cf[19:23] == bytes(4), "CIE field")
        struct.pack_into("<i", cf, 19, rt["rust_eh_personality"]["slot"]-cie-19)
        check(v.at(cie, len(cf), ".eh_frame") == cf, "exterior CIE")
        ff = bytearray.fromhex(root["fde"])
        check(ff[8:12] == bytes(4) and word(ff, 12) == N and ff[16:21] == b"\x04"+bytes(4), "FDE")
        struct.pack_into("<Ii", ff, 4, f+4-cie, pc-f-8)
        struct.pack_into("<i", ff, 17, table-f-17)
        base = v.base[".eh_frame_hdr"]
        row = struct.pack("<ii", pc-base, f-base)
        results[pc] = dict(**layout, search_hex=row.hex(), fde_hex=ff.hex(), lsda_hex=root["lsda"],
                           cie_hex=cf.hex(), call_sites=sites)
    return results


def field_keys(root, code):
    # Match by exact symbol equality inside the independent object.
    names = {o: name for o, name, _, _ in root["fields"]}
    roles = {names[i]: key for i, key in ((28, "table"), (240, "4844"), (406, "7702"),
                                         (441, "message"), (448, "location"))}
    roles.update({s: s for s in ("_rjem_sdallocx", "_Unwind_Resume")})
    for panic in ("panic_fmt", "panic_in_cleanup"):
        roles[one({n for n in names.values() if n.endswith(panic)})] = panic
    ins = {i.address+i.size-4: i for i in code if i.size >= 5}
    fields = []
    for off, name, kind, add in root["fields"]:
        key = roles[name]
        i = ins[off]
        check(add == -4 and ((kind == 2 and i.mnemonic == "lea" and "rip" in i.op_str) or
              (kind == 4 and i.mnemonic == "call" and i.bytes[0] == 0xe8) or
              (kind == 9 and i.mnemonic in ("mov", "jmp", "call") and "rip" in i.op_str)),
              "instruction field type")
        fields.append(dict(offset=off, kind=kind, key=key, instruction=i.address, mnemonic=i.mnemonic))
    check(len(fields) == len(names) == 31, "field inventory")
    return fields


def predict(v, objects):
    root = objects["transaction"]
    code = instructions(bytes.fromhex(root["body"]), 0)
    fields = field_keys(root, code)
    rt = runtime(v)
    bound, graph = census(v, objects, rt)
    metadata = frames(v, root, rt, code)
    planned = {}
    for pc, choices in bound.items():
        choices.update({k: p["va"] if k == "_Unwind_Resume" else p["slot"]
                        for k, p in rt.items() if k != "rust_eh_personality"})
        placed = bytearray.fromhex(root["body"])
        rows = []
        for field in fields:
            target = choices[field["key"]]
            off = field["offset"]
            rel32(placed, pc, off, target)
            rows.append(dict(field, to=target, displacement=word(placed, off)))
        planned[hex(pc)] = dict(start=pc, choices=choices, fields=rows, placed=placed.hex(),
                                sha256=sha(placed), metadata=metadata[pc])
    return dict(target=DIGEST, hidden=v.omit, runtime=rt, graph=graph, plans=planned)


def run(objects):
    check(sha(TARGET.read_bytes()) == DIGEST, "Linux #115 digest")
    result = None
    for fill in (0x55, 0xcc):
        v = View(fill, objects["transaction"])
        test = predict(v, objects)
        check(result is None or result == test, "projection dependent")
        result = test
        del v
    return result


if __name__ == "__main__":
    res = run(json.loads(Path(sys.argv[1]).read_bytes()))
    print("PASS two masked projections", res["target"])
    for key, r in res["plans"].items():
        print(key, r["sha256"], {k: hex(x) for k, x in r["choices"].items()})
    Path(sys.argv[2]).write_text(json.dumps(res, indent=2, sort_keys=True)+"\n")

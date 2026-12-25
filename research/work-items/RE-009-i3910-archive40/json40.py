"""Disjoint journal, map and hex users identify the JSON relocations."""
from collections import defaultdict
import struct

from common40 import ARCHIVE, encode, only, refs, require, same, shape


def key(f):
    return f["kind"], encode(f["compiled"])


def validate(v, addr, f):
    c = f["compiled"]
    referent = addr
    if f["kind"] == 9:
        require(v.in_section(addr, 8, ".got"), "slot")
        referent = v.dynamic[addr]
        same(only(v.got[referent]), addr, "multiple GOT entries")
    details = {"address": hex(addr), "referent": hex(referent)}
    if "function" in c:
        candidates = v.code(c)
        require(referent in candidates, "wrong peer function")
        details.update(matches=len(candidates), length=c["size"])
    elif "cell" in c:
        require(c["cell"].endswith("detect5cache5CACHE") and v.in_section(referent, 24, ".bss"), "CPU cache")
        details["section"] = ".bss"
    elif "data" in c:
        data = bytes.fromhex(c["data"])
        same(v.read(addr, len(data)), data, "constant or RELATIVE addend")
        if c["pointers"]:
            methods = []
            for off, model in zip(c["pointers"], f["methods"], strict=True):
                target = v.dynamic[addr+off]
                require(target in v.code(model), "vtable method")
                methods.append([off, hex(target), model["size"], len(v.code(model))])
            details["methods"] = methods
    else:
        path, line, col = c["location"]
        raw = v.read(addr, 24)
        _, n, a, b = struct.unpack("<QQII", raw)
        require(1 < n < 400, "Location path length")
        filename = v.read(v.dynamic[addr], n).decode()
        same((refs.path_tail(filename), a, b), (refs.path_tail(path), line, col), "Location")
        details["source"] = [refs.path_tail(filename), a, b]
    return details


def predict(v, forms, peers):
    names = ("slot", "nonce", "contract")
    addresses = {name: v.peer(peers[name]) for name in names}
    # The contract body itself resolves the ambiguous const_hex::encode_inner copy.
    hexf = only(i for i, f in enumerate(peers["contract"]["fields"])
                if "encode_inner" in f["compiled"].get("function", ""))
    f = peers["contract"]["fields"][hexf]
    candidates = v.code(shape(peers["hex"]))
    same(v.code(f["compiled"]), candidates)
    addresses["hex"] = v.field(addresses["contract"], f)
    require(addresses["hex"] in candidates, "const-hex call")
    wanted = {key(f): f for a, r in forms.items() if a != ARCHIVE for f in r["fields"]}
    readings = defaultdict(list)
    for name, addr in addresses.items():
        for f in peers[name]["fields"]:
            if key(f) in wanted:
                readings[key(f)].append((name, f["offset"], v.field(addr, f)))
    same(set(wanted), set(readings), "incomplete JSON witnesses")
    selected, roles = {}, []
    for k, f in wanted.items():
        obs = readings[k]
        c = f["compiled"]
        used = obs
        if "RawVecInner" in c.get("function", ""):
            # The framing line feed has its own allocator call in both journal writers.
            # Derive the compact SerializeMap reserve only from another map specialization.
            used = [x for x in obs if x[0] == "nonce"]
            require(len(used) == 3, "reserve count")
        addr = only(x[-1] for x in used)
        details = validate(v, addr, f)
        if used != obs:
            other = [(name, off, to) for name, off, to in obs if to != addr]
            same({(name, off) for name, off, _ in other}, {("slot", 0x41e), ("contract", 0x3ab)}, "LF")
            require(only(x[2] for x in other) in v.code(c), "LF reserve alternative")
        selected[k] = (addr, len(roles))
        details["witnesses"] = [[name, hex(off), hex(p), (name, off, p) in used] for name, off, p in obs]
        roles.append(details)

    # Cache pointer and the only matching CPU detector have the same GOT operand.
    cpu = only(selected[k][0] for k, f in wanted.items() if "cell" in f["compiled"])
    detector = only(v.dynamic[selected[k][0]] for k, f in wanted.items()
                    if "std_detect" in f["compiled"].get("function", ""))
    same(v.edge(detector, 0x654, b"\x48\x8b\x0d"), cpu)
    stores = {pc-detector: (op, arg) for pc, n, op, arg in v.decode(detector)}
    for off, dest in [(0x658, "rcx"), (0x666, "rcx + 8"), (0x674, "rcx + 0x10")]:
        same(stores[off], ("mov", f"qword ptr [{dest}], rax"), "cache population")
    assignments = {a: [(f["offset"], *selected[key(f)]) for f in r["fields"]]
                   for a, r in forms.items() if a != ARCHIVE}
    return assignments, dict(peers={k: hex(a) for k, a in addresses.items()},
                             hex_matches=list(map(hex, candidates)), roles=roles,
                             detector=hex(detector), cache_slot=hex(cpu), cache=hex(v.dynamic[cpu]))

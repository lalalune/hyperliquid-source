"""RE-007 #3916. Static available-margin placement on #115. MIT."""
import json
import struct
import sys
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(parent / "totals-placement"))
from replay import decode, require, v, witness, cs

sites = (0x3beb3ea, 0x3beb44b, 0x3beb454, 0x3cd271e, 0x3bebbaf,
         0x3beb6ad, 0x3beb6b4, 0x3beb6bb, 0x3beb6cc, None, None,
         0x3beb188, 0x3bebd50, 0x3bebd5c)


def run(a, b):
    name, start, end, callers, table = v.WINDOWS[1]
    require((name, start, end) == ("available", 0x3beb700, 0x3beb972), "scope")
    img = (v.ROOT / v.NODE).read_bytes()
    require(v.digest(img) == v.SHA, "node")
    sections = {s["name"]: s for s in v.sections(img)}
    def data(key):
        return v.section(img, sections[key])
    def base(key):
        return sections[key]["address"]
    text = data(".text")
    def code(lo, hi):
        return text[lo-base(".text"):hi-base(".text")]
    bounds = {r["start"]: r["end"] for r in v.eh_frame_records(img)[1]}
    require(bounds[start] == end and bounds[v.SEARCH] == 0x455cc3c, "bounds")
    dyn = {p: val for p, k, val in v.relocations(data(".rela.dyn")) if k == 8}
    ro, rel = data(".rodata"), data(".data.rel.ro")
    # This duplicate is chosen with prior knowledge of its pool context.
    msg = v.CONSTANTS[v.UNREACHABLE]
    anchor = msg + b"delayed_actionsuser_to_n_delayed_actions"
    require(ro.count(msg) > 1 and ro.count(anchor) == 1, "pool")
    literal = base(".rodata") + ro.index(anchor)
    locations = {}
    for va, (path, line, col) in v.LOCATIONS.items():
        suffix = struct.pack("<QII", len(path), line, col)
        candidates = []
        i = rel.find(suffix)
        while i >= 0:
            ptr = base(".data.rel.ro") + i - 8
            if ptr in dyn and ro.startswith(path.encode(), dyn[ptr]-base(".rodata")):
                candidates.append(ptr)
            i = rel.find(suffix, i+1)
        if va in [r[-1] for r in table]:
            require(va in candidates and (va != v.KIND or len(candidates) == 1), "Location")
            locations[va] = candidates
    prior = json.loads((parent / "records.json").read_text(encoding="utf-8"))
    for path, sha in prior["sources"].items():
        require(v.digest((v.ROOT / path).read_bytes()) == sha, path)
    raw, fields = v.functions(a)[name]
    require(a.resolve() != b.resolve() and (raw, fields) == v.functions(b)[name], "builds")
    target = code(start, end)
    require(len(raw) == len(target) == 626, "size")
    placed = bytearray(raw)
    bindings = []
    for (off, kind, add, symbol), spec, site in zip(fields, table, sites, strict=True):
        part = spec[3]
        require((off, kind, add) == spec[:3] and raw[off:off+4] == bytes(4), "RELA")
        require(symbol.startswith(part) if isinstance(part, bytes) else part in symbol, "symbol")
        row = dict(offset=off, type=kind, addend=add, source=str(part))
        if site:
            lo, = [x for x, y in bounds.items() if x <= site < y]
            hi = bounds[lo]
            require(hi <= start or lo >= end, "overlap")
            ins = decode(code(lo, hi), lo)[site]
            typ, dest = witness(ins)
            require(typ == kind, "kind")
            row.update(witness=hex(site), fde=[hex(lo), hex(hi)], bytes=ins.bytes.hex())
        else:
            dest = {0x24c: literal, 0x253: locations[v.KIND][0]}[off]
        require(dest == spec[-1], "address")
        if kind == 9:
            require(dyn[dest] == v.SLOTS[dest] and dyn[dest] in bounds, "callee")
            row.update(callee=hex(dyn[dest]))
        elif dest in locations:
            row.update(location=v.LOCATIONS[dest], path_va=hex(dyn[dest]),
                       copies=len(locations[dest]))
        elif dest == v.ERROR_VTABLE:
            require(rel.startswith(v.ERROR_HEAD, dest-base(".data.rel.ro")) and
                    dyn[dest+24] in bounds, "Debug")
            row.update(debug=hex(dyn[dest+24]))
        elif kind == 2:
            require(ro.startswith(v.CONSTANTS[dest], dest-base(".rodata")), "message")
        struct.pack_into("<i", placed, off, dest + add - start - off)
        bindings.append(dict(row, destination=hex(dest)))
    require(placed == target, "placed")
    incoming = {}
    for site in callers:
        call = decode(code(site, site+6), site)[site]
        require(witness(call) == (9, v.AVAILABLE) and dyn[v.AVAILABLE] == start, "caller")
        incoming[hex(site)] = call.bytes.hex()
    ins = decode(target, start)
    jumps = {i.address: i.operands[0].imm for i in ins.values() if i.mnemonic.startswith("j")}
    require(all(x in ins for x in jumps.values()), "jump")
    for row in bindings:
        bad = placed.copy()
        struct.pack_into("<i", bad, row["offset"], int(row["destination"], 16)+8+row["addend"]
                         -start-row["offset"])
        require(bad != target, "shift")
    require(all(v.flip(placed, i) != target for i in range(len(raw))), "flip")
    print(json.dumps(dict(node=v.SHA, va=[hex(start), hex(end)], capstone=cs.__version__,
        raw=raw.hex(), placed=placed.hex(), target=target.hex(), bindings=bindings,
        anchor=anchor.decode(), copies=ro.count(msg), callers=incoming, instructions=len(ins),
        jumps={hex(x): hex(y) for x,y in jumps.items()}, before=sum(x==y for x,y in zip(raw,target)),
        after=len(raw), flips=len(raw), shifts=len(bindings)), indent=2))


if __name__ == "__main__":
    run(*map(Path, sys.argv[1:]))

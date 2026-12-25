"""Audit destinations independently of the held-out writer bodies."""

from collections import Counter

from compiler import digest
from predict import ALLOC, BOOKS, CLOSURES, PARENT, RMP, WRITE, gaps
from image import body
from objects import require

# Cross-check the width-specific serializers against the independently rebuilt
# L4 snapshot packet. Order is (pretty, named, positional) throughout.
ADAPTERS = {
    168: (0x22B90D0, 0x22B94F0, 0x22B92C0),
    176: (0x22B9660, 0x22B9850, 0x22B99C0),
}
SIDES = {
    168: (0x229A790, 0x2273DC0, 0x22703E0),
    176: (0x229AA10, 0x22718D0, 0x2270260),
}
ALTERNATE = {390: ALLOC, 1194: PARENT, 1227: WRITE, 1249: ALLOC, 1293: ALLOC,
             1309: CLOSURES, 1344: ALLOC, 1377: CLOSURES, 1740: ALLOC}


def adapter_check(n, record):
    json_pc, rmp_pc = record["json"], record["rmp"]
    width = record["order_bytes"]
    require(n.ref(record["named"], 0x272) == rmp_pc and n.ref(record["plain"], 0x3E9) == rmp_pc,
            "same inner MessagePack collector")
    require(n.ref(record["plain"], 0x2A4) == json_pc, "same JSON collector")
    n.witness(RMP, rmp_pc)
    adapters = (n.ref(json_pc, 0x3FD), n.ref(rmp_pc, 0x2DF), n.ref(rmp_pc, 0x36B))
    require(adapters == ADAPTERS[width], "wrong snapshot width or config")
    sides = []
    for pc, first, second in zip(adapters, (39, 55, 67), (193, 217, 222), strict=True):
        wrapper = n.witness(BOOKS, pc)
        fields = n.disjoint_fields(wrapper, pc)
        require(fields[first] == fields[second], "book sides disagree")
        sides.append(fields[first])
        n.witness(BOOKS, fields[first])
    require(tuple(sides) == SIDES[width], "side serializers")
    step = n.ref(json_pc, 0x155)
    require(step == n.ref(rmp_pc, 0x208) and len(n.text(step)) == 539, "shared tree step")
    return dict(adapters=adapters, sides=sides, step=step)


def destinations(n, objects, typed, predictions):
    evidence, routes = {}, {}
    for pc, rec in predictions.items():
        routes[hex(pc)] = adapter_check(n, rec)
        by_symbol, counter = {}, Counter()
        observed = {}
        for off, kind, _, symbol in objects["pair96"]["fields"]:
            base = rec["bases"][off]
            if kind == 2:
                continue
            dest = n.dyn[base] if kind == 9 else base
            if kind == 9:
                require(n.got(dest) == base, "unique GOT cell")
            if off == 1748:
                require(base == n.resume(), "resume PLT")
                dest = "_Unwind_Resume"
            require(by_symbol.setdefault(symbol, dest) == dest, "symbol has multiple resolutions")
            require(observed.setdefault(dest, symbol) == symbol, "unexpected folding")
            key = hex(dest) if isinstance(dest, int) else dest
            if isinstance(dest, str):
                require(dest == symbol and dest in ("memcpy", "_Unwind_Resume"), "import")
                row = dict(kind="dynamic import", symbol=symbol)
            else:
                raw = n.text(dest)
                if off == 322:
                    candidate = objects["named96"]
                else:
                    candidate = objects["children"][symbol]
                original_length = len(body(candidate)) if candidate else None
                if off == 928:
                    candidate = typed[str(rec["order_bytes"])]["json"]
                    mode = "typed rebuild"
                elif off in ALTERNATE:
                    candidate = n.witness(ALTERNATE[off], dest)
                    mode = ALTERNATE[off]
                else:
                    mode = "original rebuild"
                require(candidate and not gaps(candidate, raw), "direct child " + key)
                row = dict(kind=mode, symbol=symbol, size=len(raw), target_sha256=digest(raw),
                           fresh_original_length=original_length, candidate_sha256=digest(body(candidate)),
                           relocation_count=len(candidate["fields"]),
                           checked_nonfield_bytes=len(raw) - 4 * len(candidate["fields"]))
            if key not in evidence:
                evidence[key] = dict(**row, sites=[])
            require({k: v for k, v in evidence[key].items() if k != "sites"} == row, "callee changed")
            evidence[key]["sites"].append([hex(pc), off, hex(base)])
            counter[row["kind"]] += 1
        require(len(by_symbol) == 16 and sum(counter.values()) == 27, "unique route destinations")
        routes[hex(pc)]["call_sites"] = dict(counter)
    require(len(evidence) == 18, "direct union")
    return dict(destinations=evidence, second_level=routes, archive=n.trace)

"""Object-local cleanup placement using disjoint terminal padding in the Rust personality stream."""
from bisect import bisect_left
import json
import struct
from compiler import HERE, PRIOR, only, pair, place, require, sha, unwind, witness

OWNER = 0x38c3240


def stream(t):
    # The extra alignment bytes occur at input ends. A lack of extra padding
    # gives no information. This deliberately permits multiple objects per bin.
    cie = t.fdes[OWNER]["cie"]
    ordered = sorted((f["fde"], a) for a, f in t.fdes.items() if f["cie"] == cie)
    require(all(x[1] < y[1] for x, y in zip(ordered, ordered[1:])), "non-monotone personality stream")
    stops, extent = [], {}
    for pos, a in ordered:
        # The DWARF augmentation and signed PC range occupy the first 16 bytes.
        n = struct.unpack_from("<I", t.data, pos)[0] + 4
        require(n >= 20 and n % 4 == 0, "FDE size")
        tail = t.data[pos + 16:pos + n]
        pad = len(tail) - unwind.program_end(tail)
        require(0 <= pad <= 7 and tail[len(tail)-pad:] == bytes(pad), "trailing CFA nops")
        extent[a] = dict(fde=hex(pos), size=n, nops=pad)
        if pad >= 4:
            stops.append(a)
    require(len(ordered) == 48005 and len(stops) == 232, "personality population")
    return stops, extent


def select(stops, call, pool):
    group = bisect_left(stops, call)
    return [v for v in pool if bisect_left(stops, v) == group]


def private(t):
    obj, info = pair((HERE / "private-unit.bin").read_bytes())
    require(t.sealed and info["sha256"] in json.loads((HERE / "builds.json").read_text())["objects"].values(),
            "object origin")
    image = unwind.Image(t.data, unwind.TARGET_NAMES)
    require(not unwind.differences(obj.frame(info["main_section"], 0), image.frame(OWNER)),
            "owner frame mismatch")
    pool = t.matches("private", obj.section(info["drop_section"]), info["fields"])
    require(len(pool) == 9 and all(t.fdes[a]["cie"] == t.fdes[OWNER]["cie"] for a in pool), "nine candidates")
    stops, extent = stream(t)
    slot = bisect_left(stops, OWNER)
    first, last = stops[slot-1:slot+1]
    selected = only(select(stops, OWNER, pool))
    # Deliberately erase the evidence in one direction. At least two choices
    # must then remain. This tests dependence on *both* exclusions.
    below = select(stops[slot:], OWNER, pool)
    above = select(stops[:slot], OWNER, pool)
    require(len(below) > 1 and len(above) > 1 and set(below) & set(above) == {selected},
            "object boundary controls")
    rows = []
    for a in pool:
        src, dst = obj.frame(info["drop_section"], 0), image.frame(a)
        delta = unwind.differences(src, dst)
        require(not delta or (delta == ["cfa"] and unwind.trimmed(src["cfa"]) == unwind.trimmed(dst["cfa"])),
                "different drop semantics")
        rows.append(dict(start=hex(a), group=bisect_left(stops, a), frame=extent[a],
                         padding_delta=len(dst["cfa"]) - len(src["cfa"])))
    report = dict(object=info, cie=hex(t.fdes[OWNER]["cie"]), rows=len(extent), extra_padded=len(stops),
                  stops_sha256=sha(b"".join(struct.pack("<Q", x) for x in stops)),
                  lower={hex(first): extent[first]}, upper={hex(last): extent[last]}, group=slot,
                  candidates=rows, selected=hex(selected), no_lower=list(map(hex, below)),
                  no_upper=list(map(hex, above)))
    return selected, pool, report


def calibrate(t, pool):
    # Called only after all subjects are predicted. Neither caller counts
    # nor the absence of an external user participates in private().
    actual = witness.direct_users(t, pool)
    stops, _ = stream(t)
    rows = []
    for dst in sorted(actual):
        for a, site in actual[dst]:
            require(t.fdes[a]["cie"] == t.fdes[OWNER]["cie"] and a != OWNER, "external caller")
            hits = select(stops, a, pool)
            require(hits == [dst], "other observed edge violates object bound")
            rows.append(dict(caller=hex(a), pc=hex(site), predicted=hex(hits[0]), observed=hex(dst)))
    require(len(rows) == 9 and len({x["observed"] for x in rows}) == 8, "calibration population")
    return rows


def full(t, expected, choice):
    """Optional Linux rebuild of the other 33 fields. Do not invoke the prior GC heuristic."""
    symbol, source, rows, pools, constants, slots, frame, _ = place.symbols(t, place.build())
    require(choice in pools["drop_box"], "fresh private match")
    roles = witness.checkpoint(t) | witness.imports(t)
    for role in ("drop_outer", "drop_tuple"):
        roles[role] = only(pools[role])
    require(t.external(roles["drop_outer"])[0x5b][1] == roles["drop_tuple"], "outer item")
    outer = t.fdes[roles["drop_outer"]]
    next_fde = outer["fde"] + 4 + int.from_bytes(t.read(outer["fde"], 4), "little")
    roles["drop_inner"] = only(k for k in pools["drop_inner"] if k == (outer["end"] + 15) & ~15
                               and t.fdes[k]["fde"] == next_fde)
    inbound = t.external(0x433e7a0)[0x43430d8 + 2 - 0x433e7a0]
    require(t.relative[inbound[1]] == OWNER, "disjoint commit entry")
    roles["drop_table"] = witness.follow(t, 0x433e7a0, 0xad3, 0x68e, 0xbc)[-1][2]
    require(roles["drop_table"] in pools["drop_table"], "slot table sibling")
    roles["drop_box"] = choice
    for role in ("once", "panic_in_cleanup"):
        roles[role] = t.got(only(pools[role]))
    roles.update(witness.tables(t, roles["once"]))
    for role, value in constants.items():
        pos = roles[role] if role != "file" else t.relative[roles["location"]]
        require(t.read(pos, len(value)) == value, "cold constant")
    require(all(t.relative[roles["vtable"] + off] in values for off, values in slots.items()),
            "Once vtable")
    require(place.apply(source, rows, roles, {"drop_box"}) == (PRIOR / "bounded.bin").read_bytes(),
            "33 earlier field placements")
    require(place.apply(source, rows, roles) == expected, "all 35 independent placements")
    print("Fresh ThinLTO commit, all 35 fields, four covered intervals", sha(expected))
    return source, rows, roles, pools

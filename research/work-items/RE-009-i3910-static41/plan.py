"""Source placement equations. This module has no target image, previous candidates or old results."""
from hashlib import sha256
from struct import pack


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return sha256(raw).hexdigest()


def place(code, field, pc, table):
    pos, kind, add = field
    check(kind == 2 and code[pos:pos + 4] == bytes(4), "unplaced PC32")
    return code[:pos] + pack("<i", table + add - (pc + pos)) + code[pos+4:]


def frame(method, pc, fde, cie, header):
    # zR, pcrel/sdata4. The compiler tail includes the empty augmentation length.
    cfi = bytes.fromhex(method["cfa"])
    body = pack("<IiI", fde + 4 - cie, pc - (fde + 8), method["length"]) + cfi
    check(len(body) == 16, "leaf frame")
    return pack("<I", len(body)) + body, pack("<ii", pc - header, fde - header)


def solve(compiled, layout, anchors, slots):
    # The shape list contains no FDE addresses for the selected functions.
    clone, vec, buf, unique, drop = compiled["methods"]
    lengths = {a: n for a, n in layout["shape"]}
    roots = sorted(a for a, n in lengths.items() if n == clone["length"] and
                   lengths.get(a-16) == drop["length"] and lengths.get(a+32) == unique["length"])
    check(len(roots) == len(set(roots)) == 55, "three leaf shapes")
    check(len(slots) == len(set(slots)) == 55 and all(s & 7 == 0 for s in slots), "table set")
    check(compiled["field"] == [22, 2, -4] and compiled["slots"] == [[8*j, 1, 0] for j in range(5)]
          and compiled["contents"] == "00"*40, "five source methods")
    check(all(m["cie"] == layout["cie_bytes"] for m in (clone, unique, drop)), "common CIE")
    check(anchors["names"] == [m["name"].split("17h")[0].removeprefix(".text.")
                               for m in compiled["methods"]], "method identity")
    check([anchors["sources"][j] for j in (0, 3, 4)] ==
          [sha(bytes.fromhex(m["code"])) for m in (clone, unique, drop)], "class methods")
    check(anchors["sizes"][1:3] == [120, 153] and [vec["length"], buf["length"]] == [136, 164],
          "separate conversion build")
    header, cie = layout["header"], layout["cie"]
    rank = {a:i for i, a in enumerate(sorted(lengths))}
    ordered = sorted(layout["ordinary"])
    from bisect import bisect_left
    records = []
    for pc, table in zip(roots, sorted(slots), strict=True):
        before = bisect_left(ordered, [pc-16])
        check(0 < before < len(ordered), "unbracketed leaves")
        lower, upper = ordered[before-1:before+1]
        fde = lower[1] + lower[2]
        check(lower[0] < pc - 16 and upper[0] > pc + 32 and fde + 60 == upper[1],
              "unwind predecessor and successor")
        check(rank[pc-16] + 2 == rank[pc+32], "search table order")
        callbacks = [pc, *anchors["addresses"][1:3], pc+32, pc-16]
        leaves = []
        for method, addr in ((drop, pc-16), (clone, pc), (unique, pc+32)):
            text = bytes.fromhex(method["code"])
            if addr == pc:
                text = place(text, compiled["field"], pc, table)
            record, search = frame(method, addr, fde, cie, header)
            leaves.append(dict(start=addr, code=text.hex(), fde=fde, record=record.hex(),
                               search=header+12+rank[addr]*8, index=search.hex()))
            fde += len(record)
        records.append(dict(clone=pc, table=table, callbacks=callbacks, leaves=leaves))
    return dict(records=records, tables=len(records), leaves=sum(len(r["leaves"]) for r in records))

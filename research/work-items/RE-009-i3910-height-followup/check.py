"""Verify the two root links, retained regressions and independent placement against Linux #115."""
from collections import Counter
import copy
from pathlib import Path
import sys

from place import (HERE, SHA, SAME, STARTS, HELPERS, Writer, check_link, digest, place,
                   previous, refs, require, stripped, translations, verify)
from replay import fields, records, reject, totals


def compiler(rows, folder):
    links = records(folder, "links")
    objects = (folder/"object.bin").read_bytes()
    linked = (folder/"linked.bin").read_bytes()
    parts, i = [], 0
    for row, link in zip(rows, links["matches"], strict=True):
        require(link["offset"] == i and row["harness"] == HERE.name, "object identity")
        j = i + row["bytes"]
        part = row, link, objects[i:j], linked[i:j]
        check_link(*part)
        for f, rel in zip(row["fields"], link["fields"], strict=True):
            c = f["compiled"]
            require(rel["object_addend"] == -4 and f["delta"] == 0, "unexpected addend")
            if "function" in c or "undefined" in c:
                sym = refs.plain(rel["object_symbol"].removeprefix(".text."))
                require(sym == c.get("function", c.get("undefined")), "object relocation symbol")
        parts.append(part)
        i = j
    require(i == len(objects) == len(linked) == 4585, "extraction coverage")
    print("compiler ELF", links["sha256"], "verified object and linked bytes", i)
    return parts


def changes(old, parts):
    children = {row["start"]: (row, link) for row, link, _, _ in parts[2:]}
    gained = []
    for original, (row, link, _, _) in zip(old, parts[:2], strict=True):
        require(fields(original) == fields(row) and original["sha256"] == row["sha256"]
                and original["symbol"] == row["symbol"], "field inventory changed")
        for prev, now, rel in zip(original["fields"], row["fields"], link["fields"], strict=True):
            if prev["class"] in SAME:
                require(prev["class"] == now["class"], "regression")
                continue
            require(prev["class"] == "other" and now["class"] == "code", "unexpected gain")
            child, arm = children[now["to"]]
            require(arm["symbol"] == rel["name"] == rel["object_symbol"], "different linked symbol")
            require(rel["function"] == [arm["start"], child["bytes"], arm["linked_sha256"], child["sha256"]],
                    "different linked callee")
            gained.append((row["start"], now["offset"], now["to"]))
            print("resolved", row["start"], "+"+hex(now["offset"]), now["to"],
                  prev["compiled"]["size"], "->", child["bytes"], "linked", hex(arm["start"]))
    require(gained == [(STARTS[0], 0x3df, HELPERS[0]), (STARTS[0], 0x574, HELPERS[0]),
                       (STARTS[0], 0x5d3, HELPERS[1]), (STARTS[1], 0x61e, HELPERS[1])], "changes")


def regression(target, folder, selected):
    for mode, size in (("original", 788), ("byte", 409)):
        sample = records(folder, mode)
        for row in sample:
            verify.check(target, row)
        for r, good in zip(sample[:2], selected, strict=True):
            require(fields(r) == fields(good) and r["sha256"] == good["sha256"], "control changed roots")
        bad = [(r["start"], f["offset"], f["to"], f["compiled"]["size"])
               for r in sample[:2] for f in r["fields"] if f["class"] not in SAME]
        require(bad == [(STARTS[0], i, HELPERS[0], size) for i in (0x3df, 0x574)], "lost negative")
        require(totals(sample[:2]) == (2, 3807, 79, 77), "negative count")
        print(mode, "39 units", size, "byte write_uint", verify.summary(sample[:2]))


def controls(target, old, parts, slim, links, raw, result):
    root, info, _, linked = parts[0]
    for name, row, kind, change in (
        ("overclaimed old code", old[0], "other", lambda r, f: f.update({"class": "code"})),
        ("call operand", root, "code", lambda r, f: f.update(to=hex(int(f["to"], 16)+16))),
        ("missing operand", root, "code", lambda r, f: r["fields"].remove(f)),
        ("code hash", root, "code", lambda r, f: f["compiled"].update(sha256="0"*64)),
        ("native import", root, "symbol", lambda r, f: f["compiled"].update(undefined="wrong")),
    ):
        bad = copy.deepcopy(row)
        change(bad, next(f for f in bad["fields"] if f["class"] == kind))
        reject(name, lambda: verify.check(target, bad))
    damaged = copy.deepcopy(info)
    next(r for r in damaged["fields"] if "got" in r)["got"][1] = 0
    reject("GOT type", lambda: check_link(root, damaged, parts[0][2], linked))
    changed = bytes([linked[0] ^ 1])+linked[1:]
    reject("linked byte with new digest",
           lambda: check_link(root, dict(info, linked_sha256=digest(changed)), parts[0][2], changed))
    damaged = copy.deepcopy(parts)
    child = damaged[2][1]
    child["start"] += 16
    reject("wrong called instance", lambda: changes(old, damaged))
    view = Writer(target, slim, links)
    reject("held read", lambda: view.read(slim[0]["start"], 1))
    (x, a), (y, b) = view.local.values()
    require(len(a) == len(b) == 2 and a == b and x-y == 0x5a0, "tracker layout")
    reject("collapsed trackers", lambda: translations([(x, a), (x, b)]))
    reject("tracker spacing", lambda: translations([(x, a), (y+1, b)]))
    chosen = next(f for f in slim[0]["fields"] if f["compiled"].get("size") == 405)
    off = view.pos(0x4d6d890+0x1b6, ".text")
    first = slim[0]["start"]
    view.data[off] ^= 1
    reject("one disagreeing integer witness", lambda: view.resolve(first, chosen))
    altered = copy.copy(target)
    altered.elf = copy.copy(target.elf)
    data = bytearray(target.elf.data)
    for r in slim:
        i = view.pos(r["start"], ".text")
        data[i:i+r["size"]] = b"\x5a"*r["size"]
    altered.elf.data = data
    require(place(altered, slim, links, raw) == result, "held inputs affected placement")
    print("12 corruptions rejected, predictions unchanged with both root bodies poisoned")


def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    target = refs.Target()
    require(digest(target.elf.data) == SHA, "wrong artifact")
    print("node #115", SHA)
    old, rows, children = previous(), records(folder, "records"), records(folder, "children")
    require(tuple(r["start"] for r in rows+children) == STARTS+HELPERS, "wrong scope")
    parts = compiler(rows+children, folder)
    links = [p[1] for p in parts[:2]]
    raw = b"".join(p[2] for p in parts[:2])
    slim = stripped(rows)
    computed = place(target, slim, links, raw)
    choices, placed = computed
    require(choices == records(folder, "predictions") and placed == (folder/"placed.bin").read_bytes(), "prediction")
    print("rules", dict(sorted(Counter(x[1] for r in choices["rows"] for x in r["values"]).items())))
    require(placed == b"".join(target.elf.body(r["start"], r["size"]) for r in slim), "predicted bytes")
    print("predicted", len(placed), digest(placed))
    for row in old+rows+children:
        verify.check(target, row)
    print("prior", verify.summary(old))
    print("today", verify.summary(rows))
    require(totals(old) == (2, 3807, 79, 75) and totals(rows) == (2, 3807, 79, 79), "root scores")
    changes(old, parts)
    for r, n in zip(children, (3, 18), strict=True):
        print("child", r["start"], verify.summary([r]))
        require(totals([r])[-1] == n, "deeper score")
    residual = []
    for f in children[0]["fields"]:
        if f["class"] not in SAME:
            a = int(f["to"], 16)
            residual.append((f["offset"], f["compiled"]["size"], target.elf.fdes[a]["end"]-a))
            print("deeper mismatch", hex(f["offset"]), hex(a), "compiler, node", *residual[-1][1:])
    require(residual == [(0x68, 393, 402), (0x92, 391, 397), (0xd5, 400, 410)], "width controls")
    regression(target, folder, rows)
    controls(target, old, parts, slim, links, raw, computed)
    if folder.resolve() != HERE and (HERE/"records.json").exists():
        require(rows == records(HERE, "records"), "published records differ")
        print("fresh root records equal")
    print("PASS")


if __name__ == "__main__":
    main()

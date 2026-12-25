"""Recheck #115 references with the shared classifier and replay the complete link slices."""
import copy
from pathlib import Path
import sys

from place import WORK, predict
from replay import SHA, SAME, check_link, digest, fields, records, refs, reject, require, score, totals, verify

HERE = Path(__file__).resolve().parent
STORE, RELEASE = 0x5828a30, 0x57e3180
SCOPE = [(STORE, 1355), (0x51eb190, 1625), (0x1629690, 261), (RELEASE, 620),
         (0x58287c0, 373), (0x5af60d0, 533), (0x4e3a980, 477), (0x57e1970, 206),
         (0x57c48f0, 244), (0x5c842e0, 201), (0x141e264, 21), (0x1680cab, 20)]


def check_package(t, mode, rows, info, obj, linked):
    require([(int(r["start"], 16), r["bytes"]) for r in rows] ==
            (SCOPE if mode == "fixed" else SCOPE[:1]), "scope")
    offset = 0
    for row, item in zip(rows, info["matches"], strict=True):
        require(row["harness"] == HERE.name+"/"+mode, "wrong build")
        verify.check(t, row)
        require(item["offset"] == offset, "slice offset")
        end = offset + item["size"]
        check_link(row, item, obj[offset:end], linked[offset:end])
        for f, rel in zip(row["fields"], item["fields"], strict=True):
            c = f["compiled"]
            name = c.get("function", c.get("undefined"))
            if name is not None:
                require(refs.plain(rel["object_symbol"].removeprefix(".text.")) == name, "object reference")
            require(f["delta"] == rel["object_addend"]+4, "object addend")
        offset = end
    require(offset == len(obj) == len(linked), "coverage")
    print(mode, info["sha256"], "bodies, bytes, fields, hits", totals(rows))


def calls(rows, matches):
    root, parent = rows[0], matches[0]
    targets = {r["start"]: (r, i) for r, i in zip(rows[1:], matches[1:], strict=True)}
    seen = []
    for f, rel in zip(root["fields"], parent["fields"], strict=True):
        if f["to"] not in targets:
            continue
        child, arm = targets[f["to"]]
        require(rel["function"] == [arm["start"], child["bytes"], arm["linked_sha256"], child["sha256"]],
                "reference must reach this linked instance")
        require(rel["object_symbol"].removeprefix(".text.") == arm["symbol"], "different mangled name")
        if child["start"] in (hex(RELEASE), "0x57e1970"):
            require(arm["object"] == parent["object"] and not rel["name"] and
                    rel["object_symbol"].startswith(".text.") and
                    rel["value"]+rel["addend"]+4 == arm["start"], "local release")
            require(len(set(arm["copies"])) == 3 and arm["start"] in arm["copies"], "local copies")
        if child["start"] == hex(RELEASE):
            require(len(arm["other_sizes"]) == 1 and arm["other_sizes"][0][0] == 555, "duplicate census")
        if f["offset"] == 0x172:
            require(rel["got"][1:] == [8, arm["start"], ""], "local UTC GOT")
        seen.append(f["offset"])
    require(seen == [0x29, 0xd3, 0x149, 0x172, 0x193, 0x225, 0x2f7, 0x311, 0x46b,
                     0x48a, 0x4ac, 0x539, 0x547], "missing cross-check")


def same_window(a, b):
    require(all(a[k] == b[k] for k in ("start", "bytes", "symbol", "sha256")) and
            fields(a) == fields(b), "different caller or relocation set")


def changes(old, root, parent):
    same_window(old, root)
    require(score(old) == 25 and score(root) == len(root["fields"]) == 29, "caller counts")
    changed = []
    for was, now, rel in zip(old["fields"], root["fields"], parent["fields"], strict=True):
        if was["class"] in SAME:
            require(now["class"] == was["class"], "lost field")
            continue
        require(was["class"] == "other" and now["class"] == "code", "classification")
        before, after = was["compiled"]["size"], now["compiled"]["size"]
        changed.append((now["offset"], int(now["to"], 16), before, after))
        print("resolved", "+"+hex(now["offset"]), now["to"], before, "->", after, "link", hex(rel["function"][0]))
    require(changed == [(0xd3, 0x51eb190, 1623, 1625), (0x172, 0x1629690, 264, 261),
                        (0x48a, RELEASE, 581, 620), (0x539, RELEASE, 581, 620)], "unexpected changes")


def preserve(t, children):
    prior = WORK/"RE-009-i3910-primary-reference"
    earlier = records(prior, "children") + records(prior, "records")
    compared = {}
    for child in children:
        old_forms = [r for r in earlier if r["start"] == child["start"]]
        for old in old_forms:
            verify.check(t, old)
            require(old["sha256"] == child["sha256"] and fields(old) == fields(child), "child scope")
            for f, g in zip(old["fields"], child["fields"], strict=True):
                if f["class"] in SAME:
                    require(f["class"] == g["class"], "lost child match")
            compared[child["start"]] = score(old)
    require(compared == {"0x51eb190": 38, "0x58287c0": 18, "0x5af60d0": 8,
                         "0x4e3a980": 4, "0x57e1970": 5}, "historical children")
    print("earlier child matches retained", compared)


def negatives(t, where, root):
    for mode, expected in (("generic", [(0xd3, 1535)]), ("original", [(0x225, 533), (0x2f7, 533)])):
        pkg = records(where, mode)
        rows = pkg["records"]
        check_package(t, mode, rows, pkg["link"], bytes.fromhex(pkg["object"]), bytes.fromhex(pkg["linked"]))
        row, = rows
        same_window(row, root)
        misses = [(f["offset"], f["compiled"]["size"]) for f in row["fields"] if f["class"] not in SAME]
        require(misses == expected, "negative changed")
        print(mode, "failed at", [(hex(off), size) for off, size in misses])


def placement(t, where, root, obj):
    stripped = copy.deepcopy(root)
    for f in stripped["fields"]:
        del f["class"], f["to"]
    changed = copy.copy(t)
    changed.elf = copy.copy(t.elf)
    data = bytearray(t.elf.data)
    changed.elf.data = data
    start = t.elf._offset(".text", STORE)
    data[start:start+len(obj)] = b"\x5a"*len(obj)
    predictions, code = predict(changed, stripped, obj)
    require(predictions == records(where, "predictions") and code == (where/"placed.bin").read_bytes(), "prediction")
    require(len(code) == 1355 and t.elf.body(STORE, len(code)) == code, "placed bytes")
    print("all 1355 bytes reproduced with caller poisoned and labels removed", digest(code))
    data[t.elf._offset(".text", 0x57c49f0+0x33c+2)] ^= 1
    reject("contradictory UTC witness", lambda: predict(changed, stripped, obj))
    reject("bad compiler byte", lambda: predict(t, stripped, bytes([obj[0] ^ 1])+obj[1:]))


def corruptions(t, old, rows, links, obj, raw):
    root, parent = rows[0], links[0]
    for name, row, cls, change in (
            ("destination", root, "code", lambda r, f: f.update(to="0x100000")),
            ("body", root, "code", lambda r, f: f["compiled"].update(sha256="f"*64)),
            ("external symbol", root, "symbol", lambda r, f: f["compiled"].update(undefined="__wrong")),
            ("omitted edge", root, "code", lambda r, f: r["fields"].remove(f)),
            ("historical false positive", old, "other", lambda r, f: f.update({"class": "code"}))):
        bad = copy.deepcopy(row)
        change(bad, next(f for f in bad["fields"] if f["class"] == cls))
        reject(name, lambda: verify.check(t, bad))
    arm = links[3]
    other, more = [a for a in arm["copies"] if a != arm["start"]]
    short, = arm["other_sizes"]
    print("release copies", [hex(x) for x in arm["copies"]], "other size", short[0], hex(short[1]))
    for name, replacement in (("second local release", other),
                              ("third local release", more), ("short release", short[1])):
        altered = copy.deepcopy(links)
        altered[3]["start"] = replacement
        reject(name, lambda: calls(rows, altered))
    altered = copy.deepcopy(links)
    altered[7]["start"] = next(a for a in links[7]["copies"] if a != links[7]["start"])
    reject("alternate I/O destructor", lambda: calls(rows, altered))
    altered = copy.deepcopy(parent)
    next(f["got"] for f in altered["fields"] if f["offset"] == 0x172)[1] = 0
    reject("UTC GOT type", lambda: check_link(root, altered, obj, raw))
    altered = copy.deepcopy(parent)
    raw = bytes([raw[0] ^ 1])+raw[1:]
    altered["linked_sha256"] = digest(raw)
    reject("linked mutation with refreshed hash", lambda: check_link(root, altered, obj, raw))


def main():
    where = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    t = refs.Target()
    require(digest(t.elf.data) == SHA, "wrong target")
    print("node #115", SHA)
    old, = [r for r in records(WORK/"RE-009-i3910-primary-reference", "records") if r["start"] == hex(STORE)]
    verify.check(t, old)
    root, = records(where, "records")
    rows = [root]+records(where, "children")
    info = records(where, "links")
    links = info["matches"]
    obj = (where/"object.bin").read_bytes()
    raw = (where/"linked.bin").read_bytes()
    check_package(t, "fixed", rows, info, obj, raw)
    calls(rows, links)
    changes(old, root, links[0])
    preserve(t, rows[1:])
    print("before", verify.summary([old]))
    print("after", verify.summary([root]))
    print("dependencies", verify.summary(rows[1:]))
    for r in rows[1:]:
        print(r["start"], score(r), "/", len(r["fields"]), "open",
              [(hex(f["offset"]), f["class"]) for f in r["fields"] if f["class"] not in SAME])
    negatives(t, where, root)
    placement(t, where, root, obj[:root["bytes"]])
    corruptions(t, old, rows, links, obj[:root["bytes"]], raw[:root["bytes"]])
    if where.resolve() != HERE and (HERE/"records.json").exists():
        require([root] == records(HERE, "records"), "changed caller")
        print("fresh caller matches")
    print("PASS")


if __name__ == "__main__":
    main()

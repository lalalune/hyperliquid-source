"""Statically replay compiler records, linker resolutions and equivalence checks against #115."""
import collections
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
RC = Path("research/work-items/RE-009-i3910-storage-reference-check")
sys.path.insert(0, str(RC))
import refs

spec = importlib.util.spec_from_file_location("storage_checker", RC / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SAME, require = refs.SAME, refs.require
SCOPE = ("archive-index", "archive-point", "prefix", "keys")


def history():
    return [r for r in json.loads((RC.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json").read_text()) if r["harness"] in SCOPE]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def score(row):
    return sum(f["class"] in SAME for f in row["fields"])


def check_link(record, info, body, raw):
    """The exact source ELF, independent of any node address. No relocation bytes copied from the node."""
    n = info["size"]
    require(n == record["bytes"] == len(raw) == len(body), "extent")
    require(digest(body) == record["sha256"] and digest(raw) == info["linked_sha256"], "function digest")
    require(info["node_window"] == record["start"] and refs.plain(info["symbol"]) == record["symbol"], "identity")
    require(len(info["fields"]) == len(record["fields"]), "field count")
    result = bytearray(body)
    for rel, f in zip(info["fields"], record["fields"], strict=True):
        off, kind = rel["offset"], rel["kind"]
        require((off, kind) == (f["offset"], f["kind"]), "relocation mismatch")
        require(body[off:off+4] == bytes(4), "nonzero addend bytes")
        target = rel["value"]+rel["addend"]+4
        if kind == 9:
            operand, typ, addr, imp = rel["got"]
            require((typ == 8 and addr == target) or (typ == 6 and imp == rel["name"]), "linker GOT")
            dest = addr
        elif "plt" in rel:
            operand, _, imp = rel["plt"]
            require(kind == 4 and imp == rel["name"] and target == 0, "linker PLT")
            dest = 0
        else:
            require(kind in (2, 4), "unknown relocation")
            operand = dest = target
        c = f["compiled"]
        if "function" in c:
            addr, size, physical_hash, masked_hash = rel["function"]
            require(addr == dest-f["delta"] and size == c["size"] and masked_hash == c["sha256"],
                    "linked function")
            require(len(physical_hash) == 64, "function hash")
        if "undefined" in c:
            require(rel["name"] == c["undefined"], "linker symbol")
        struct.pack_into("<i", result, off, operand-(info["start"]+off+4))
    require(bytes(result) == raw, "linked bytes")


def records(folder, name):
    return json.loads((folder / (name+".json")).read_text())


def totals(rows):
    return len(rows), sum(r["bytes"] for r in rows), sum(len(r["fields"]) for r in rows), sum(map(score, rows))


def fields(row):
    return [(f["offset"], f["kind"], f["delta"], f["to"]) for f in row["fields"]]


def check_artifacts(where, roots, children):
    links = records(where, "links")
    objects = (where / "object.bin").read_bytes()
    linked = (where / "linked.bin").read_bytes()
    offset, matches = 0, {}
    require(list(links) == ["native", "omitted", "siblings"], "expected three links")
    for name, package in links.items():
        harness = HERE.name+"/"+name
        active = [r for r in roots if r["harness"] == harness]
        rows = active + [r for r in children if r["harness"] == harness]
        print(name, package["sha256"], "roots", totals(active), "additional bodies", totals(rows[len(active):]))
        rows.sort(key=lambda r: (int(r["start"], 16), r["symbol"]))
        for row, info in zip(rows, package["matches"], strict=True):
            require(info["offset"] == offset, "extraction offset")
            end = offset + info["size"]
            body, raw = objects[offset:end], linked[offset:end]
            check_link(row, info, body, raw)
            key = harness, info["start"]
            require(key not in matches, "duplicate linked symbol")
            matches[key] = row, info, body, raw
            offset = end
    require(len(matches) == len(roots)+len(children) and offset == len(objects) == len(linked), "coverage")
    return matches


def member(matches, root):
    item, = [v for v in matches.values() if v[0] == root]
    return item


def check_changed(old, selected, matches):
    """For a disputed call, require the symbol reached by the real Rust link to be the matched body."""
    before = {r["start"]: r for r in old}
    require(len(selected) == len(before) == 9, "scope")
    changed, verified = 0, 0
    for r in selected:
        original = before[r["start"]]
        require(r["sha256"] == original["sha256"] and fields(r) == fields(original), "changed scope or field")
        _, info, _, _ = member(matches, r)
        for was, now, rel in zip(original["fields"], r["fields"], info["fields"], strict=True):
            if was["class"] not in SAME:
                require(was["class"] == "other" and now["class"] == "code", "unexpected change")
                print("resolved", r["start"], "+"+hex(now["offset"]), now["to"], was["compiled"]["size"],
                      "->", now["compiled"]["size"], "linked", hex(rel["function"][0]))
                changed += 1
            if "function" not in rel:
                continue
            dest, n, raw_hash, masked_hash = rel["function"]
            key = r["harness"], dest
            if key not in matches:
                require(was["class"] in SAME, "disputed destination missing from link")
                continue
            child, arm, _, _ = matches[key]
            require(child["start"] == now["to"] and n == child["bytes"] and
                    raw_hash == arm["linked_sha256"] and masked_hash == child["sha256"], "wrong compiler instance")
            verified += 1
    require((changed, verified) == (12, 15), "changed or corroborated link count")


def check_regression(target, roots, matches):
    for name, expected in (("native", (7, 3326, 121, 121)), ("omitted", (7, 3326, 121, 118))):
        require(totals([r for r in roots if r["harness"].endswith("/"+name)]) == expected, "profile count")
    samples = {}
    for r in roots:
        if r["harness"].endswith("/siblings"):
            continue
        _, info, _, _ = member(matches, r)
        for f, rel in zip(r["fields"], info["fields"], strict=True):
            if f["to"] != "0x2a0d810":
                continue
            c = f["compiled"]
            body = bytes.fromhex(rel["pin_body"])
            require(len(body) == c["size"] == 576 and digest(body) == c["sha256"], "get_pinned hash")
            node = refs.raw_equal.closure.masked(target.elf.body(int(f["to"], 16), len(body)),
                                                 [(a, 4) for a in c["fields"]])
            diffs = [i for i in range(len(node)) if node[i] != body[i]]
            mode = r["harness"].split("/")[-1]
            good = mode == "native"
            require(diffs == ([] if good else [0x1a4, 0x1a5, 0x1a6, 0x1a8]), "get_pinned regression changed")
            require(f["class"] == ("code" if good else "other"), "get_pinned verdict")
            samples.setdefault(mode, []).append((body[0x1a4:0x1a9].hex(), node[0x1a4:0x1a9].hex()))
    for mode in ("native", "omitted"):
        require(len(samples[mode]) == 3 and len(set(samples[mode])) == 1, "missing repeated caller")
        print(mode, "get_pinned +0x1a4 build, node", *samples[mode][0], "three callers")


def reject(name, check):
    try:
        check()
    except (AssertionError, ValueError, SystemExit):
        print("rejected", name)
        return
    raise SystemExit(f"control passed: {name}")


def controls(target, rows, old, matches, stripped, inputs, expected):
    import blind
    cases = [
        ("call destination", "code", lambda r, f: f.update(to=hex(int(f["to"], 16)+16))),
        ("direct code", "code", lambda r, f: f["compiled"].update(sha256="0"*64)),
        ("missing field", "code", lambda r, f: r["fields"].remove(f)),
        ("constant", "data", lambda r, f: f["compiled"].update(data="ff"+f["compiled"]["data"][2:])),
        ("table", "table", lambda r, f: f["compiled"]["arms"].reverse()),
        ("external name", "symbol", lambda r, f: f["compiled"].update(undefined="__wrong")),
        ("historical mismatch relabelled", "other", lambda r, f: f.update({"class": "code"})),
    ]
    for name, cls, corrupt in cases:
        original, index = next((r, i) for r in (old if cls == "other" else rows)
                               for i, f in enumerate(r["fields"]) if f["class"] == cls)
        row = copy.deepcopy(original)
        corrupt(row, row["fields"][index])
        reject(name, lambda: verify.check(target, row))
    row, info, body, raw = member(matches, rows[0])
    damaged = copy.deepcopy(info)
    cell = next(f["got"] for f in damaged["fields"] if "got" in f)
    cell[1] = 0
    reject("compiler GOT type", lambda: check_link(row, damaged, body, raw))
    damaged = copy.deepcopy(info)
    changed = bytes([raw[0] ^ 1])+raw[1:]
    damaged["linked_sha256"] = digest(changed)
    reject("linked opcode with refreshed hash", lambda: check_link(row, damaged, body, changed))
    view = blind.Blind(target, stripped)
    first = stripped[0]["start"]
    reject("held-out access", lambda: view.read(first, 1))
    altered = dict(inputs)
    altered[first] = bytes([inputs[first][0] ^ 1])+inputs[first][1:]
    reject("bad compiler input", lambda: blind.predict(target, stripped, altered))
    sample = next(r for r in stripped if r["start"] == 0x2697f20)
    cleanup = next(f for f in sample["fields"] if f["compiled"].get("size") == 48)
    candidates = view.code(cleanup["compiled"])
    votes = view.nearby(sample["start"], candidates)
    require(len(candidates) == 119 and len(votes) == 7 and sum(v[3] for v in votes) == 4, "drop census")
    for site, off, dest, stack in votes:
        print("cleanup", hex(site), "+"+hex(off), "to", hex(dest), "stack" if stack else "other")
    site, off, chosen, _ = next(v for v in votes if v[3])
    rival = blind.only(x for _, _, x, _ in votes if x != chosen)
    struct.pack_into("<i", view.data, view.pos(site+off, ".text"), rival-site-off-4)
    reject("contradictory nearby call", lambda: view.resolve(sample["start"], cleanup))
    # Poison every measured function before constructing the disjoint view a second time.
    altered_target = copy.copy(target)
    altered_target.elf = copy.copy(target.elf)
    data = bytearray(target.elf.data)
    for r in stripped:
        at = view.pos(r["start"], ".text")
        data[at:at+r["size"]] = bytes([0x5a])*r["size"]
    altered_target.elf.data = data
    require(blind.predict(altered_target, stripped, inputs) == expected, "held data influenced a prediction")
    print("12 corruptions rejected, prediction unchanged with all nine roots poisoned")


def main():
    import blind
    target = refs.Target()
    require(digest(target.elf.data) == SHA, "different node")
    where = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    old, selected = history(), records(where, "records")
    roots, children = records(where, "all-rows"), records(where, "children")
    require(selected == refs.best(roots), "selection")
    require(totals(old) == (9, 3810, 140, 128) and totals(selected) == (9, 3810, 140, 140), "record counts")
    print("node #115", SHA)
    matches = check_artifacts(where, roots, children)
    stripped = blind.stripped(selected)
    inputs = {int(r["start"], 16): member(matches, r)[2] for r in selected}
    computed = blind.predict(target, stripped, inputs)
    predictions, placed = computed
    require(predictions == records(where, "predictions") and placed == (where/"placed.bin").read_bytes(),
            "disjoint prediction record")
    modes = collections.Counter(f[1] for r in predictions for f in r["fields"])
    print("predicted", dict(sorted(modes.items())))
    for r in predictions:
        body = placed[r["offset"]:r["offset"]+r["size"]]
        require(body == target.elf.body(int(r["start"], 16), r["size"]), "predicted bytes differ")
    print("all predicted bytes agree", len(placed), digest(placed))
    for row in old + selected + roots + children:
        verify.check(target, row)
    print("old", verify.summary(old))
    print("new", verify.summary(selected))
    check_changed(old, selected, matches)
    check_regression(target, roots, matches)
    controls(target, selected, old, matches, stripped, inputs, computed)
    if where.resolve() != HERE and (HERE/"records.json").exists():
        require(selected == records(HERE, "records"), "fresh roots changed")
        print("fresh selected records match")
    print("PASS")


if __name__ == "__main__":
    main()

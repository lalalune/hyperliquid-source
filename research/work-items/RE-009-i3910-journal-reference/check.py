"""Compare both journal callers, and their separately measured helpers, against static #115."""
import argparse
import collections
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "research/work-items/RE-009-i3910-storage-reference-check"))
import refs  # noqa: E402
spec = importlib.util.spec_from_file_location("journal_audit", refs.HERE / "verify.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

require = refs.require
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FRAME, CODE, HEX, SSSE3 = 0x38dc850, 0x3916360, 0x4592490, 0x47358a0
PRIMARY = {"frame": FRAME, "code": CODE}
COMMON = {HEX, SSSE3, 0x43cd0e0, 0x43bd550, 0x43bd910}
WANTED = {
    "frame": COMMON | {FRAME, 0x3d3f240, 0x38f6c90, 0x14c37f0},
    "code": COMMON | {CODE, 0x4199e30, 0x41c6110, 0x41c5d30, 0x3d52310},
}
SERIALIZER = "code..StoredCode$u20$as$u20$serde_core..ser..Serialize$GT$9serialize"
CONTROL = {SERIALIZER: [300, 465, 593], "13write_bin_len": [413, 980], "15serialize_bytes": [65, 177]}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def objects(folder):
    for f in sorted(folder.glob("*.o")):
        yield refs.uc.Object(f.read_bytes())


def compile_records(target, build):
    """Run the existing reference checker. Keep the real unplaced objects separately."""
    lib = refs.placer.library()
    records, bodies, control = [], {}, {}
    for unit, wanted in WANTED.items():
        folder = build / unit
        rows = refs.windows(folder, target, sorted(wanted), lib)
        for r in rows:
            del r["body"]  # discard verifier-filled operands
            r["harness"] = "journal-reference-" + unit
        selected = refs.best(rows)
        require({int(r["start"], 16) for r in selected} == wanted, f"missing {unit} functions")
        records.extend(selected)
        by_size = collections.defaultdict(list)
        for r in selected:
            by_size[r["bytes"]].append(r)
        for obj in objects(folder):
            for names, sec, off, size in obj.functions():
                for r in by_size.get(size, []):
                    if refs.plain(sorted(names)[0]) != r["symbol"]:
                        continue
                    code, masks = obj.body(sec, off, size)
                    if digest(refs.raw_equal.closure.masked(code, masks)) != r["sha256"]:
                        continue
                    require(list(masks) == [(f["offset"], 4) for f in r["fields"]], "relocation mask")
                    key = unit + "/" + r["start"]
                    require(bodies.setdefault(key, code.hex()) == code.hex(), "distinct unplaced bodies")
    for needle, expected in CONTROL.items():
        matches = []
        for obj in objects(build / "control"):
            for names, sec, off, size in obj.functions():
                if any(needle in n for n in names):
                    code, masks = obj.body(sec, off, size)
                    matches.append({"bytes": size, "sha256": digest(code), "fields": [o for o, _ in masks]})
        control[needle] = sorted(matches, key=lambda m: m["bytes"])
        require([m["bytes"] for m in control[needle]] == expected, "unhinted rmp control")
    top = [r for r in records if int(r["start"], 16) in PRIMARY.values()]
    helpers = [r for r in records if int(r["start"], 16) not in PRIMARY.values()]
    return {"records.json": top, "helpers.json": helpers, "unplaced.json": bodies, "control.json": control}


def field(r, at):
    f, = [v for v in r["fields"] if v["offset"] == at]
    return f


def verify(target, data):
    top, children = data["records.json"], data["helpers.json"]
    bodies = data["unplaced.json"]
    require([int(r["start"], 16) for r in top] == [FRAME, CODE], "primary windows")
    require([len(r["fields"]) for r in top] == [26, 12], "primary field counts")
    require(all(f["class"] in refs.SAME for r in top for f in r["fields"]), "unmatched direct field")
    expected = {(u, va) for u, addresses in WANTED.items() for va in addresses}
    rows = {}
    for r in top + children:
        audit.check(target, r)
        unit = r["harness"].removeprefix("journal-reference-")
        va = int(r["start"], 16)
        rows[unit, va] = r
        raw = bytes.fromhex(bodies[unit + "/" + r["start"]])
        require(len(raw) == r["bytes"] and digest(raw) == r["sha256"], "unplaced code")
        require(all(raw[f["offset"]:f["offset"] + 4] == bytes(4) for f in r["fields"]), "filled operand")
    require(set(rows) == expected and len(top + children) == len(bodies) == len(expected), "record coverage")
    for u, va, at in (("frame", FRAME, 0x163), ("code", CODE, 0x89)):
        callee = rows[u, HEX]
        for r, pos, child in [(rows[u, va], at, callee), (callee, 0x8a, rows[u, SSSE3])]:
            f = field(r, pos)
            require(f["kind"] == 4 and f["class"] == "code" and f["to"] == child["start"], "direct call")
            require(f["compiled"]["sha256"] == child["sha256"], "inconsistent callee")
            require(target.read(int(r["start"], 16) + pos - 1, 1) == b"\xe8", "expected call opcode")
        require(callee["bytes"] == 387 and rows[u, SSSE3]["bytes"] == 319, "encoder size")
        require(field(callee, 0x152)["compiled"]["location"] == [
            "/source/vendor/const-hex-1.14.0/src/lib.rs", 561, 20], "const-hex location")
        for addr, pos in [(HEX, 0x53)] + ([(0x3d3f240, 0x2b)] if u == "frame" else []):
            cache = field(rows[u, addr], pos)
            require(cache["class"] == "cell" and cache["to"] == "0x6500098"
                    and cache["compiled"]["cell"].endswith("5cache5CACHE"), "CPU feature cache")
    for u, va in sorted(expected):
        unknown = {f["offset"] for f in rows[u, va]["fields"] if f["class"] not in refs.SAME + ("cell",)}
        expect = {0x18, 0x51, 0x5d, 0x65, 0x94} if va == 0x14c37f0 else set()
        require(unknown == expect, f"additional unresolved fields at {va:#x}")
    for needle, expected in CONTROL.items():
        require([m["bytes"] for m in data["control.json"][needle]] == expected, "control output")
    print("PASS", audit.summary(top))
    for r in top:
        body = bytes.fromhex(bodies[r["harness"].removeprefix("journal-reference-") + "/" + r["start"]])
        node = target.read(int(r["start"], 16), len(body))
        equal = sum(a == b for a, b in zip(body, node))
        print(f"{r['start']} {equal}/{len(body)} unplaced bytes equal, "
              f"{len(body) - 4 * len(r['fields'])} outside compiler fields")
    print("PASS both 387 B const-hex callers and their 319 B SSSE3 targets")
    print("Supporting comparisons", audit.summary(children))


def controls(target, data):
    def reject(r, label):
        try:
            audit.check(target, r)
        except (ValueError, SystemExit, AssertionError):
            return
        raise SystemExit("accepted " + label)

    by_start = {r["start"]: r for r in data["records.json"]}
    old = json.loads((HERE / "legacy.json").read_text(encoding="utf-8"))
    count = 0
    for row in old:
        for wrong in row["fields"]:
            bad = copy.deepcopy(by_start[row["start"]])
            f = field(bad, wrong["offset"])
            require(wrong["to"] == f["to"] and wrong["class"] == "other" and f["class"] == "code", "old field")
            f["compiled"] = wrong["compiled"]
            reject(bad, "legacy callee")
            count += 1
    require(count == 9, "nine legacy callee controls")
    for r in by_start.values():
        for original in r["fields"]:
            if original["class"] != "code":
                continue
            for damage in ("to", "body"):
                bad = copy.deepcopy(r)
                f = field(bad, original["offset"])
                if damage == "to":
                    f["to"] = hex(int(f["to"], 16) + 1)
                else:
                    f["compiled"]["sha256"] = "0" * 64
                reject(bad, damage)
                count += 1
        bad = copy.deepcopy(r)
        bad["fields"].pop(0)
        reject(bad, "dropped field")
        bad = copy.deepcopy(r)
        bad["sha256"] = "0" * 64
        reject(bad, "bad caller")
        count += 2
    enc = next(r for r in data["helpers.json"] if r["start"] == hex(HEX))
    bad = copy.deepcopy(enc)
    field(bad, 0x152)["compiled"]["location"][1] += 1
    reject(bad, "const-hex source line")
    print(f"PASS {count + 1} controls rejected, including all nine legacy callees")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--emit", type=Path)
    args = parser.parse_args()
    require(not args.emit or args.objects, "--emit needs --objects")
    target = refs.Target()
    require(digest(target.elf.data) == NODE, "target digest")
    print("node #115", NODE)
    if args.objects:
        built = compile_records(target, args.objects)
        if args.emit:
            verify(target, built)
            controls(target, built)
            args.emit.mkdir()
            for name, obj in built.items():
                (args.emit / name).write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            return
    data = {name: json.loads((HERE / name).read_text(encoding="utf-8"))
            for name in ("records.json", "helpers.json", "unplaced.json", "control.json")}
    if args.objects:
        for name in built:
            require(data[name] == built[name], "recompiled output differs: " + name)
        print("PASS recompiled objects, references, and unhinted rmp control equal the supplied records")
    verify(target, data)
    controls(target, data)


if __name__ == "__main__":
    main()

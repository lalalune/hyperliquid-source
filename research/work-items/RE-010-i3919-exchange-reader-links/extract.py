"""Describe the relocations of registered exchange readers (RE-002 reader harnesses) from freshly rebuilt harness objects.

Reads compiler output and previous.json only, never the target.
extract.py <build-root> writes symbols.json. build.sh makes <build-root>.
Same method as RE-010-i3919-exchange-decoder-links/extract.py; only the object search differs.
"""
import collections
import glob
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("visitor_links_extract",
                                              HERE.parent / "RE-007-alt-serde-visitor-links/extract.py")
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)


def source_location(raw, refs):
    """[crate, path in the crate, line, column] of a panic Location, without the build directory."""
    if len(raw) != 24 or len(refs) != 1 or refs[0][0] or "bytes" not in refs[0][1]:
        return None
    size, line, column = struct.unpack_from("<QII", raw, 8)
    found = re.search(rb"^.*/([^/]+?)(?:-\d[^/]*)?/(src/[^\0]+\.rs)$", bytes.fromhex(refs[0][1]["bytes"])[:size])
    return [found[1].decode(), found[2].decode(), line, column] if found else None


def data_object(path, owner, symbol, addend, bodies):
    """A vtable or other constant with pointers: its size, plain bytes, and what each pointer names.

    BASE.describe expects a PC-relative addend for data and a function start for code.
    """
    obj = BASE.parse(path)
    _, _, index, value, _ = obj["symbols"][symbol]
    if index <= 0 or not obj["names"][index].startswith(".data.rel.ro") or value + addend + 4 != 0:
        return None
    raw, refs = bytearray(obj["data"][index]), []
    for at, kind, target, add in sorted(obj["relocations"].get(index, ())):
        if kind != 1:
            return None
        raw[at:at + 8] = bytes(8)
        inner = obj["symbols"][target][2]
        code = inner <= 0 or obj["names"][inner].startswith(".text")
        refs.append([at, BASE.describe(path, owner, target, add if code else add - 4, bodies)])
    place = source_location(raw, refs)
    return {"location": place} if place else {"object": raw.hex(), "pointers": refs}


def described(path, name, bodies):
    out = []
    for at, kind, symbol, addend in BASE.functions(path)[name][3]:
        what = BASE.describe(path, name, symbol, addend, bodies)
        if "unresolved" in what and kind == 2:
            what = data_object(path, name, symbol, addend, bodies) or what
        out.append({"offset": at, "kind": kind, "addend": addend, **what})
    return out


def main(root):
    windows = json.loads((HERE / "previous.json").read_text())["windows"]
    wanted = {w["source"]["body_sha256"] for w in windows}
    found = collections.defaultdict(list)
    seen = set()
    for path in sorted(glob.glob(f"{root}/**/*.rcgu.o", recursive=True)):
        content = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        if "no-opt" in path or content in seen:
            continue
        seen.add(content)
        for name, (_, _, body, _) in BASE.functions(path).items():
            digest = hashlib.sha256(body).hexdigest()
            if digest in wanted:
                found[digest].append((path, name))
    bodies, rows, kept, missing, disagree = {}, [], [], [], 0
    for window in windows:
        digest, pool = window["source"]["body_sha256"], []
        packet = window["evidence"].split("/")[2].removeprefix("RE-002-node115-")
        own = [c for c in found[digest] if c[0].startswith(f"{root}/{packet}/")]
        if not own:
            missing.append(window["id"])
            continue
        pool = [described(path, name, bodies) for path, name in own]
        fields = []
        for same in zip(*pool, strict=True):
            agreed = {k: same[0][k] for k in ("offset", "kind", "addend")}
            if all(x == same[0] for x in same):
                agreed = same[0]
            else:
                agreed["unresolved"] = "equal bodies refer to different things"
                disagree += 1
            fields.append(agreed)
        kept.append(window)
        rows.append({"id": window["id"], "body_sha256": digest, "options": [{"symbol": own[0][1], "fields": fields}]})
    for body in bodies.values():
        body["literals"] = [bytes.fromhex(x).split(b"/home/")[0].hex() for x in body["literals"]]
    (HERE / "previous.json").write_text(json.dumps({"schema_version": 1, "windows": kept},
                                                   separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    (HERE / "symbols.json").write_text(json.dumps({"schema_version": 1, "bodies": dict(sorted(bodies.items())),
                                                   "windows": rows}, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    kinds = collections.Counter(next(k for k in ("code", "pool", "bytes", "jump", "table", "object", "location", "unresolved") if k in f)
                                for r in rows for f in r["options"][0]["fields"])
    print("windows described", len(rows), "not rebuilt", missing)
    print("fields", sum(kinds.values()), dict(kinds), "left open because equal bodies differ", disagree)


if __name__ == "__main__":
    main(sys.argv[1])

"""RE-005 / #3912: the RE-010 Action serializer harness under one more build setting.

RE-010 compiles its harness with six codegen-unit limits (and five with `inline-maps`). This
packet compiles the same committed source with default features and 10 codegen units, through
its own fixed checkout path, and runs RE-010 own search (`search()`: bytes outside relocations,
string literals, jump tables, accepted callers). It keeps the functions no other packet registers,
plus the accepted callers that establish them.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles the harness and requires the same records.
--build DIR --write stores the records chosen against the current registry.
--register adds the windows of the stored records to research/byte-windows.json.
--build DIR --path P builds through another checkout path and only reports what it would add
(the layout control: rustc orders codegen units by crate hashes, which include the path).
"""
import argparse
import bisect
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
_spec = importlib.util.spec_from_file_location(
    "re010_rebuild", ROOT / "research/work-items/RE-010-alt-action-serializers/rebuild.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)
require = R.require

FIXED = Path("/tmp/node115-re005-i3912-twins-a")
FEATURES, UNITS = "", 10
REGISTRY = ROOT / "research/byte-windows.json"
DOLLAR = chr(36)


def build(directory):
    R.FIXED = FIXED
    FIXED.symlink_to(ROOT)
    try:
        return R.build(directory, FEATURES, UNITS)
    finally:
        FIXED.unlink()


def taken_spans():
    return sorted((w["start"], w["end"]) for w in R.load_registry(ROOT)["windows"]
                  if w["target"] == "node115" and not w["source"]["path"].startswith(REL + "/"))


def overlaps(spans, start, end):
    at = bisect.bisect_left(spans, (end,))
    return any(e > start for _, e in spans[max(0, at - 4):at])


def select(image, accepted):
    """New functions, the accepted callers that establish them and the payload callers of new generics."""
    spans = taken_spans()
    new = sorted(s for s in accepted if not overlaps(spans, s, image.ends[s])
                 and not accepted[s][0][0].startswith(R.VENDORED))
    keep, queue = set(new), list(new)
    generics = {s for s in new if not R.own(accepted[s][0][0])}
    for start, ((name, body, fields), basis) in accepted.items():
        if R.own(name):
            for field, what in fields:
                if field["kind"] == R.PLT32 and what[0] == "symbol":
                    callee = image.operand(start, field["offset"])
                    if callee in generics and accepted[callee][0][0] == what[1] and start not in keep:
                        keep.add(start)
                        queue.append(start)
    while queue:
        basis = accepted[queue.pop()][1]
        if isinstance(basis, int) and basis not in keep:
            keep.add(basis)
            queue.append(basis)
    return new, keep


def type_name(symbol):
    return symbol.split(DOLLAR + "GT" + DOLLAR)[0].split("..")[-1]


def window(record, image, index, called, again):
    start, basis = record["start"], record["basis"]
    own = R.own(record["symbol"])
    attributed = own or start in called
    evidence = REL + "/comparison.json"
    why = R.BASIS[basis] if isinstance(basis, str) else "called from matched caller %#x" % basis
    what = ("action-wire Serialize for %s" % type_name(record["symbol"]) if own else
            "Serializer generic instantiated for an Action payload (%s)" % record["symbol"] if attributed else
            "serde/rmp-serde generic instance, caller not established (%s)" % record["symbol"])
    extra = {} if own else {"dependency": "vendored-crates"}
    kind = "first-party clean-room rebuild" if own else "published-crate rebuild"
    if start in again:
        kind += " (reused for an additional target copy of the same compiled body)"
    return dict(id="node115-fp-i3912-alt-u10-%x" % start,
                label=what + " (RE-010 harness, default features, 10 units)",
                component="action-wire" if attributed else "foundation", **extra, target="node115",
                start=start, end=record["end"],
                target_body_sha256=R.digest(image.body(start)),
                source=dict(path=REL + "/bodies.bin", encoding="binary", offset=record["source_offset"],
                            body_sha256=record["source_body_sha256"]),
                source_kind=kind,
                boundary_basis="Complete #115 .text FDE; " + why,
                evidence=evidence, relocations=dict(path=evidence, pointer=["records", index, "relocations"]))


def register(image, document):
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    ids = {w["id"] for w in R.load_registry(ROOT)["windows"]}
    spans, added = taken_spans(), []
    called, again = R.action_called(image, document["records"]), R.reused(document["records"])
    for index, record in enumerate(document["records"]):
        if record["start"] not in document["registered"]:
            continue
        w = window(record, image, index, called, again)
        require(not overlaps(spans, w["start"], w["end"]), "%x overlaps another window" % w["start"])
        if w["id"] not in ids:
            registry["windows"].append(w)
            added.append(w)
    for name in ("comparison.json", "bodies.bin"):
        registry["evidence_sha256"][REL + "/" + name] = R.digest((HERE / name).read_bytes())
    REGISTRY.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    return len(added), sum(w["end"] - w["start"] for w in added)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, metavar="DIR")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--path", type=Path, metavar="P")
    args = parser.parse_args()
    global FIXED
    if args.path:
        require(not args.write and not args.register, "--path only reports")
        FIXED = args.path
    image = R.Image(R.NODE.read_bytes())
    path, bodies = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        accepted = R.search(image, build(args.build))
        print("accepted by RE-010 search:", len(accepted))
        if args.path:
            new, keep = select(image, accepted)
            print("path", FIXED, "unregistered", len(new), "bytes", sum(image.ends[x] - x for x in new))
            for x in new:
                print("  %#x %d %s" % (x, image.ends[x] - x, type_name(accepted[x][0][0])))
            return
        if args.write:
            new, keep = select(image, accepted)
            found, data = R.records(image, {s: accepted[s] for s in keep}, b"")
            document = dict(target_sha256=R.SHA, build=dict(features=FEATURES, units=UNITS, path=str(FIXED)),
                            registered=new, records=found)
            path.write_text(json.dumps(document, separators=(",", ":")) + "\n", encoding="utf-8")
            bodies.write_bytes(data)
        else:
            stored = json.loads(path.read_text(encoding="utf-8"))
            starts = {r["start"] for r in stored["records"]}
            require(starts <= set(accepted), "build lacks stored records")
            found, data = R.records(image, {s: accepted[s] for s in starts}, b"")
            require(found == stored["records"] and data == bodies.read_bytes(), "build differs from stored result")
            print("build reproduces", len(found), "stored records")
    document = json.loads(path.read_text(encoding="utf-8"))
    total = R.measure(image, document["records"], bodies.read_bytes())
    new = [r for r in document["records"] if r["start"] in document["registered"]]
    total.update(registered_functions=len(new), registered_bytes=sum(r["end"] - r["start"] for r in new))
    print(json.dumps(total))
    data = bodies.read_bytes()
    called = R.action_called(image, document["records"])
    for r in new:
        basis = r["basis"] if isinstance(r["basis"], str) else "caller %#x" % r["basis"]
        size = r["end"] - r["start"]
        body = data[r["source_offset"]:r["source_offset"] + size]
        equal = sum(a == b for a, b in zip(body, image.body(r["start"])))
        owner = "payload" if R.own(r["symbol"]) else ("generic, payload caller" if r["start"] in called else "generic, no payload caller")
        print("%#x %d equal-in-place %d %s [%s] %s" % (r["start"], size, equal, basis, owner, R.short(r["symbol"])[-70:]))
    if args.register:
        print("registered functions, bytes:", *register(image, document))


if __name__ == "__main__":
    main()

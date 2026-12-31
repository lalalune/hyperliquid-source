"""Extend the #115 Slice C census with descriptor drops and both extra registrations."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-011-i3922-log-cancellation/verify.py"
spec = importlib.util.spec_from_file_location("logs", BASE)
logs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logs)
rpc, require = logs.receipt, logs.require


def extend(read, fdes, ptr, prior):
    entries = {row["start"]: row for row in prior}
    additions, routes = {}, []

    def edge(site, opcode):
        require(read(site, len(opcode)) == opcode, f"instruction {site:#x}")
        end = site + len(opcode) + 4
        return end + struct.unpack("<i", read(end-4, 4))[0]

    def add(va, role):
        end = fdes[va]["end"]
        require(va >= 0x2b00000 and va not in entries, "outside extension or duplicate")
        row = dict(start=va, end=end, role=role, sha256=rpc.digest(read(va, end-va)))
        require(additions.setdefault(va, row) == row, "conflicting role")

    def descriptor(method, register, slot):
        desc = edge(register+0x68, b"\x48\x8d\x05")
        drop, once, callback = (ptr[desc+i] for i in [0, 24, 40])
        require(ptr[desc+32] == callback, "callback mismatch")
        add(register, "registration")
        add(drop, "closure drop")
        require(fdes[drop]["end"] == drop+16 and read(drop, 9) == bytes.fromhex("488b07f048ff087506")
                and read(drop+15, 1) == b"\xc3" and edge(drop+9, b"\xff\x25") == slot,
                "closure release slot")
        routes.append(dict(method=method, registration=register, descriptor=desc, drop=drop,
                           once=once, callback=callback, release_slot=slot, release_body=ptr[slot]))
        return desc, once, callback

    for r in json.loads(rpc.ROUTES.read_bytes())["routes"]:
        triple = descriptor(r["method"], int(r["register"], 16), 0x64e6eb8)
        require(triple == tuple(int(r[key], 16) for key in ("descriptor", "once", "callback")),
                "core route")
    for method, site, slot in [
        ("net_version", 0x2e377fe, 0x64e6ea8),
        ("web3_clientVersion", 0x2e37b1c, 0x64e6eb0),
    ]:
        literal = edge(site, b"\x48\x8d\x15")
        require(read(literal, len(method), ".rodata") == method.encode() and
                read(site+18, 5) == b"\xb9"+struct.pack("<I", len(method)), "method name")
        ctor = edge(site-5, b"\xe8")
        add(ctor, "context constructor")
        desc, once, callback = descriptor(method, edge(site+23, b"\xe8"), slot)
        add(once, "consuming shim")
        add(callback, "callback")
        require(edge(once+0x50, b"\xe8") == callback, "crossed callback")
        for call in (ctor+0xb8, once+0x60, once+0x7f):
            require(edge(call, b"\xff\x15") == slot, "crossed release slot")
        routes[-1].update(constructor=ctor, literal=literal)
    require(len(routes) == len({row["descriptor"] for row in routes}) == 28, "route count")
    return dict(routes=routes, added=[additions[k] for k in sorted(additions)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    read, fdes, ptr, routes = rpc.target()
    prior = logs.census(read, fdes, ptr, routes)["fdes"]
    doc = extend(read, fdes, ptr, prior)
    doc.update(target_sha256=rpc.SHA, base=BASE.parent.name, base_sha256=rpc.digest(BASE.read_bytes()))
    print(HERE.name, rpc.SHA, "capstone", logs.cs.__version__)
    for index, key in [(0, "drop"), (24, "once")]:
        # A common final helper cannot authenticate a specific closure or callback.
        bad = ptr.copy()
        bad[doc["routes"][-1]["descriptor"]+index] = doc["routes"][-2][key]
        try:
            extend(read, fdes, bad, prior)
        except ValueError as exc:
            print("swapped", key, "rejected", exc)
        else:
            raise ValueError("crossed route accepted")
    file = HERE / "dispatch.json"
    if args.write:
        file.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    require(json.loads(file.read_bytes()) == doc, "dispatch drift")
    rows = prior + doc["added"]
    # Batch 4 also has inline records. A shard-only check misses them.
    from byte_progress import load_registry
    registry = load_registry(logs.ROOT)
    require(registry["targets"]["node115"]["sha256"] == rpc.SHA, "registry target")
    candidates = {r["start"]: r for r in rows}
    groups = {"dependency": [], "first-party": [], "absent": []}
    for w in registry["windows"]:
        if w["target"] != "node115" or w["start"] not in candidates:
            continue
        r = candidates.pop(w["start"])
        require((w["end"], w["target_body_sha256"]) == (r["end"], r["sha256"]), "extent or digest")
        groups["dependency" if "dependency" in w else "first-party"].append(r)
    groups["absent"] = list(candidates.values())
    for label, group in [("added", doc["added"]), ("union", rows), *groups.items()]:
        print(label, len(group), "FDEs", sum(r["end"]-r["start"] for r in group), "bytes")
    print("absent", " ".join(hex(va) for va in sorted(candidates)))


if __name__ == "__main__":
    main()

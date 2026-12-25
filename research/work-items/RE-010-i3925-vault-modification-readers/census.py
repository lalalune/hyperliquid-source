#!/usr/bin/env python3
"""Compare the two serde_json readers of VoteGlobalVaultModification in plan.json with the objects of build.sh.

census.py --write DIRS                compare the objects in DIRS (comma separated) and save bodies.bin and census.json
census.py --register                  write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIRS]   recheck the packet, optionally against fresh objects
census.py --callees DIRS              compare every compiled callee with the function #115 calls at the same place
census.py --near DIRS                 sizes of the compiled readers of the record (controls)
The ELF, object and operand checks are those of the trading-state JSON packet.
"""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("json_census", HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text())
STARTS = [int(x, 16) for x in PLAN["starts"]]
TEXT = PLAN["records"][0]["names"][0].encode()
plain = base.attribution


def objects(dirs, crate):
    return [p for d in str(dirs).split(",") for p in sorted(Path(d).glob("*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF"]


def attribution(symbol, plan, text):
    """The buffered reader's body is serde's ContentDeserializer, credited like its rmp_serde sibling 0x3a6f630."""
    if not any(TEXT in x for x in text):
        return None, None
    if "ContentDeserializer" in symbol.split(" as ")[0]:
        return "foundation", "vendored-crates"
    return plain(symbol, plan, text)


def readers(dirs):
    """Compiled deserialize_struct instances for the record's visitor."""
    for path in objects(dirs, None):
        for fn in base.Obj(path).funcs:
            if "18deserialize_struct" in fn[0] and "27VoteGlobalVaultModification" in fn[0]:
                yield fn


def callees(dirs):
    t = base.Target()
    bodies = {}
    for path in objects(dirs, None):
        for name, body, rel, *_ in base.Obj(path).funcs:
            bodies.setdefault((path.parent, name), (body, [{"offset": o, "type": k, "addend": a} for o, k, _, a in rel]))
    folder = {p: p.parent for p in objects(dirs, None)}
    found = base.candidates(t, dirs, PLAN["crate"])
    for start in STARTS:
        obj, fn = found[start][0]
        here = next(d for d in set(folder.values()) if (d, fn[0]) in bodies)
        rows = {}
        for off, kind, sym, addend in fn[2]:
            if (here, sym.name) not in bodies:
                continue
            at = start + off + 4 + struct.unpack("<i", t.read(start + off, 4))[0]
            at = t.rel.get(at) if kind in base.GOT else at
            body, rel = bodies[here, sym.name]
            size = t.fde[at] - at
            same = size == len(body) and base.byte_progress.compare(body, t.read(at, size), rel)["relocation_qualified"]
            rows.setdefault((at, size, len(body), same), []).append(off)
        good = [r for r in rows if r[3]]
        print(f"{start:#x}: {len(good)} of {len(rows)} compiled callees equal outside their fields")
        for (at, size, mine, same), offs in sorted(rows.items()):
            if not same:
                print(f"  differs: {at:#x} {size} bytes in #115, {mine} compiled, called at {', '.join(f'+{o - 1:#x}' for o in offs)}")


base.objects = objects
base.attribution = attribution
base.occupied = lambda: lambda a, e: a not in STARTS
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIRS")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIRS")
    p.add_argument("--callees", metavar="DIRS")
    p.add_argument("--near", metavar="DIRS")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.register:
        base.register()
    if a.verify:
        d = base.verify(a.rebuild)
        assert [w["start"] for w in d["windows"]] == STARTS
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
    if a.callees:
        callees(a.callees)
    if a.near:
        t = base.Target()
        want = {w["body_sha256"] for w in json.loads((HERE / "census.json").read_text())["windows"]}
        for fn in readers(a.near):
            kind = "buffered" if "19ContentDeserializer" in fn[0] else "direct"
            error = "serde_json" if "10serde_json" in fn[0] else "rmp_serde"
            print(kind, error, len(fn[1]), "equal" if base.hashlib.sha256(fn[1]).hexdigest() in want else "not equal")

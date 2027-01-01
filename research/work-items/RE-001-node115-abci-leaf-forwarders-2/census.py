"""Static node #115 ABCI leaf vtable forwarders, second cohort. Run at repository root.

Extends RE-001-node115-abci-leaf-forwarders from its 34-extent ledger interval to
every remaining six-byte FF 25 forwarder whose GOT slot holds one of the compiled
leaf writers or constructors. DEST lists the child destinations compared in
RE-001-node115-abci-buffered-leaves and RE-001-node115-abci-leaf-constructors with
the leaves.rs function compiled for each; LAYOUT is the receiver size and alignment
implied by each writer argument type.
"""
import argparse
import importlib.util
import json
import struct

import numpy as np
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-abci-leaf-forward2-"
FIRST = ITEMS / "RE-001-node115-abci-leaf-forwarders"
spec = importlib.util.spec_from_file_location("leaf_forwarders_first", FIRST / "census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Target, SHA, require, compare, unwind, sha, slot = (base.Target, base.SHA, base.require,
    base.compare, base.unwind, base.sha, base.slot)

DEST = {
    0x141b700: "byte", 0x1419c90: "word", 0x141b470: "word", 0x14199b0: "wide",
    0x141b3c0: "wide", 0x1419900: "real", 0x141ba80: "fixed16", 0x141b9b0: "fixed20",
    0x141b530: "fixed32", 0x141bb50: "fixed32", 0x141bdb0: "date", 0x141b1e0: "packed_time",
    0x14196d0: "leaf", 0x1419a60: "leaf", 0x141a020: "leaf",
}
LAYOUT = {"byte": (1, 1), "word": (4, 4), "wide": (8, 8), "real": (8, 8), "fixed16": (16, 1),
          "fixed20": (20, 1), "fixed32": (32, 1), "date": (4, 4)}
COUNT = 77


def models(obj):
    """The two methods of every compiled trait object in forward.o."""
    tables = {}
    for i in obj.rela:
        raw = obj.section(i)
        if not obj.section_name(i).startswith(".data.rel.ro.") or len(raw) != 40:
            continue
        rels = obj.relocations(i)
        require(set(rels) in ({24, 32}, {0, 24, 32}), "object table")
        methods = {}
        for field in (24, 32):
            k, idx, add = rels[field]
            p, typ, sc, off, size = obj.syms[idx]
            name = obj.text(p)
            require((k, add, typ, off, size) == (1, 0, 2, 0, 6), "method extent")
            body, spans = obj.body(sc, off, size)
            (at, (kind, callee, a)), = obj.relocations(sc).items()
            s, _, defined, _, _ = obj.syms[callee]
            symbol = obj.text(s)
            require((at, kind, a, defined) == (2, 9, -4, 0) and spans == ((2, 4),), "GOTPCREL")
            require(("5fresh" in name and "11constructor4leaf" in symbol) if field == 32
                    else "5visit" in name, "method role")
            methods[field] = dict(name=name, callee=symbol, section=sc, code=body.hex(),
                                  relocation=dict(offset=at, kind=kind, addend=a, width=4))
        writer = methods[24]["callee"]
        require(writer not in tables, "ambiguous writer")
        tables[writer] = dict(header=raw[:24].hex(), drop=0 in rels, methods=methods)
    require(len(tables) == 13, "table count")
    return tables


def children(t):
    """Re-check the compiled child comparison behind every destination."""
    hits = {}
    for packet in ("buffered-leaves", "leaf-constructors"):
        folder = ITEMS / ("RE-001-node115-abci-" + packet)
        b = (folder / "bodies.bin").read_bytes()
        doc = json.loads((folder / "census.json").read_bytes())
        require(doc.get("sha256", doc.get("target_sha256")) == SHA, "child target")
        for r in doc["records"]:
            dest = r["start"]
            if dest not in DEST:
                continue
            require(r.get("symbol", "leaf") == DEST[dest], "child role")
            n = r["end"] - dest
            raw = t.read(dest, n)
            code = b[r["source_offset"]:r["source_offset"] + n]
            require(sha(code) == r["source_body_sha256"] and sha(raw) == r["target_body_sha256"]
                    and t.fde[dest] == r["end"], "child identity")
            masks = [dict(offset=q["offset"], kind=q.get("kind", q.get("type")),
                          width=q.get("width", q.get("size")), addend=q["addend"])
                     for q in r["relocations"]]
            require(compare(code, raw, masks)["relocation_qualified"], "child")
            hits[hex(dest)] = dict(packet=folder.name, role=DEST[dest], target_sha256=sha(raw))
    require(len(hits) == len(DEST), "missing child")
    return hits


def first_cohort():
    """Forwarders already compared by the first packet."""
    doc = json.loads((FIRST / "census.json").read_bytes())
    return {r["start"] for r in doc["records"] if r["end"] - r["start"] == 6}


def analyze(blob):
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    obj = unwind.Object(blob)
    tables = models(obj)
    kids = children(t)
    first = first_cohort()
    relro, got = image.secs[".data.rel.ro"], image.secs[".got"]

    def inside(p, s):
        return s["address"] <= p < s["address"] + s["size"]

    def relative(p):
        k, sym, value = t.rela[p]
        require((k, sym) == (8, 0), "relative reference")
        return value

    def resolve(a):
        if t.fde.get(a, 0) - a == 6 and t.read(a, 2) == b"\xff\x25":
            return relative(slot(a, t.read(a, 6)))
        return a

    refs_to = {}
    for p, v in t.rela.items():
        if v[:2] == (8, 0):
            refs_to.setdefault(v[2], []).append(p)
    tx = image.secs[".text"]
    code_bytes = np.frombuffer(t.b[tx["offset"]:tx["offset"] + tx["size"]], dtype=np.uint8)
    disp = code_bytes[1:-3].astype(np.int64)
    for k in (1, 2, 3):
        disp |= code_bytes[1 + k:len(code_bytes) - 3 + k].astype(np.int64) << (8 * k)
    disp = np.where(disp >= 2**31, disp - 2**32, disp)
    dest_of = np.arange(len(disp)) + tx["address"] + 5 + disp
    is_call = code_bytes[:-4] == 0xE8

    rip_dest = np.arange(len(disp)) + tx["address"] + 5 + disp

    def rip_users(p):
        return [int(x) + 1 + tx["address"] for x in np.nonzero(rip_dest == p)[0]]

    def calls(a):
        return [int(x) + tx["address"] for x in np.nonzero(is_call & (dest_of == a))[0]]

    records, bodies, seen = [], set(), []
    for a in sorted(t.fde):
        raw = t.read(a, 6)
        if t.fde[a] != a + 6 or raw[:2] != b"\xff\x25":
            continue
        g = slot(a, raw)
        if t.rela.get(g, (0,))[:2] != (8, 0) or relative(g) not in DEST:
            continue
        dest = relative(g)
        role = DEST[dest]
        if a in first:
            seen.append(a)
            continue
        field = 32 if role == "leaf" else 24
        refs = sorted(refs_to.get(a, []))
        ds = [p - field for p in refs if inside(p, relro)]
        gots = [p for p in refs if inside(p, got)]
        sites = calls(a)
        got_users = {hex(p): list(map(hex, rip_users(p))) for p in gots}
        require((ds or sites or any(got_users.values())) and len(ds) + len(gots) == len(refs), "xrefs")
        descs = []
        for d in ds:
            require(d + 24 in t.rela and d + 32 in t.rela and d + 8 not in t.rela
                    and d + 16 not in t.rela, "descriptor shape")
            visit, fresh = relative(d + 24), relative(d + 32)
            writer, ctor = resolve(visit), resolve(fresh)
            require((field == 32 and fresh == a) or (field == 24 and visit == a), "selected slot")
            size, align = struct.unpack("<QQ", t.read(d + 8, 16))
            require(align and align & (align - 1) == 0 and size % align == 0, "vtable layout words")
            if field == 24 and role in LAYOUT:
                require(LAYOUT[role] == (size, align), "receiver layout")
            descs.append(dict(descriptor=hex(d), size=size, align=align, visit=hex(visit),
                              fresh=hex(fresh), writer=hex(writer), writer_role=DEST.get(writer),
                              constructor=hex(ctor),
                              drop=hex(relative(d)) if d in t.rela else None))
        method = tables[role]["methods"][24] if field == 24 else tables["wide"]["methods"][32]
        code = bytes.fromhex(method["code"])
        bodies.add(code)
        masks = [method["relocation"]]
        metrics = compare(code, raw, masks)
        require(metrics["relocation_qualified"], "body")
        frame = obj.frame(method["section"], 0)
        target = image.frame(a)
        result = unwind.cause(frame, target)
        require(result == "equal" and target["lsda"] is None, "unwind " + result)
        require(unwind.cause(dict(frame, range=5), target) == "range", "range control")
        for i in range(6):
            mutated = bytearray(raw)
            mutated[i] ^= 1
            passes = compare(code, mutated, masks)["relocation_qualified"]
            require((not passes) if i < 2 else (passes and slot(a, mutated) != g), "bit control")
        records.append(dict(start=a, end=a + 6, source_offset=0, role=role, target_hex=raw.hex(),
            source_body_sha256=sha(code), target_body_sha256=sha(raw), comparison=metrics,
            relocations=masks, field=field, got=hex(g), destination=hex(dest),
            incoming=list(map(hex, refs)), got_entries=got_users, call_sites=list(map(hex, sites)),
            descriptors=descs,
            symbol=method["name"], unwind=result))
    require(sorted(seen) == sorted(first), "first cohort")
    require(len(records) == COUNT, "cohort %d" % len(records))
    body, = bodies
    return body, dict(target_sha256=SHA, object_sha256=sha(blob), children=kids,
                      first_cohort=len(seen),
                      models={k: dict(header=v["header"], drop=v["drop"],
                                      methods={f: m["name"] for f, m in v["methods"].items()})
                              for k, v in tables.items()},
                      records=records)


def build_delta(records, bodies_sha, census_sha):
    src, ev = REL + "/bodies.bin", REL + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        require(r["comparison"]["relocation_qualified"], "qualified")
        if not r.get("role") or not r.get("destination"):
            raise ValueError("empty forwarder role or destination")
        label = "ABCI leaf %s forwarder to %s (%#x)" % (r["role"], r["destination"], a)
        windows.append(dict(id=WINDOW_PREFIX + format(a, "x"), component="abci", target="node115",
            start=a, end=r["end"], label=label, evidence=ev,
            target_body_sha256=r["target_body_sha256"], source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE, matching STT_FUNC and CFI, descriptor and slot checked",
            source=dict(path=src, offset=r["source_offset"], length=r["end"] - a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "separate builds")
    blob = (args.first / "forward.o").read_bytes()
    require(blob == (args.second / "forward.o").read_bytes(), "objects differ")
    body, doc = analyze(blob)
    out = [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=1) + "\n").encode())]
    for name, payload in out:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name)
    print("node115", SHA, "two builds identical")
    print(doc["first_cohort"], "forwarders compared by RE-001-node115-abci-leaf-forwarders")
    for r in doc["records"]:
        m = r["comparison"]
        print("%#x..%#x" % (r["start"], r["end"]), r["role"], m["raw_equal_bytes"], "raw",
              m["equal_non_relocation_bytes"], "stable", r["unwind"], r["destination"],
              len(r["descriptors"]), "descriptors", len(r["got_entries"]), "got", len(r["call_sites"]), "calls")

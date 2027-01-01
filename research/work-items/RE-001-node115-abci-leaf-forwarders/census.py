"""Static node #115 ABCI leaf vtable forwarders. Run at repository root."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-abci-leaf-forward-"
sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

# Independent of compiler output. A GOT slot may have a twin with the same addend.
SLOTS = {
    0x64df4e0: (0x1419a60, "leaf"), 0x64df4e8: (0x1419c90, "word"),
    0x64df4f8: (0x141a020, "leaf"), 0x64df530: (0x14199b0, "wide"),
    0x64df538: (0x14199b0, "wide"), 0x64df550: (0x14196d0, "leaf"),
    0x64df560: (0x14196d0, "leaf"), 0x64df5a0: (0x141b1e0, "packed_time"),
    0x64df5a8: (0x141b3c0, "wide"), 0x64df5b0: (0x141b470, "word"),
    0x64df5c0: (0x141b700, "byte"), 0x64df5d8: (0x141ba80, "fixed16"),
    0x64df5e0: (0x141bb50, "fixed32"), 0x64df600: (0x141b9b0, "fixed20"),
}
PARTNERS = {0x41d6980: "empty", 0x3b84cf0: "empty", 0x430b920: "empty",
            0x45a8d00: "empty", 0x43ce3f0: "text", 0x4305850: "record",
            0x43087c0: "variant"}
LEDGER = ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv"


def sha(b):
    return sha256(b).hexdigest()


def models(obj):
    """Recover the two methods from each actual trait object, including aliases."""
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
    require(len(tables) == 11, "table count")
    return tables


def verify_children(t):
    """Check the compiled comparisons behind all outgoing jump destinations."""
    hits = {}
    wanted = dict(SLOTS.values())
    for packet in ("buffered-leaves", "leaf-constructors"):
        folder = ITEMS / ("RE-001-node115-abci-" + packet)
        b = (folder / "bodies.bin").read_bytes()
        doc = json.loads((folder / "census.json").read_bytes())
        require(doc.get("sha256", doc.get("target_sha256")) == SHA, "child target")
        for r in doc["records"]:
            dest = r["start"]
            if dest not in wanted:
                continue
            role = r.get("symbol", "leaf")
            n = r["end"] - dest
            raw = t.read(dest, n)
            at = r["source_offset"]
            code = b[at:at+n]
            require(sha(code) == r["source_body_sha256"] and sha(raw) == r["target_body_sha256"]
                    and t.fde[dest] == r["end"] and role == wanted[dest], "child identity")
            masks = [dict(offset=q["offset"], kind=q.get("kind", q.get("type")),
                          width=q.get("width", q.get("size")), addend=q["addend"])
                     for q in r["relocations"]]
            metrics = compare(code, raw, masks)
            require(metrics["relocation_qualified"], "child")
            hits[hex(dest)] = dict(packet=folder.name, role=role, target_sha256=sha(raw),
                                   source_sha256=sha(code), comparison=metrics)
    require(len(hits) == len(wanted), "missing child")
    return hits


def slot(a, raw):
    require(len(raw) == 6 and raw[:2] == b"\xff\x25", "indirect tail jump")
    return a + 6 + struct.unpack_from("<i", raw, 2)[0]


def analyze(blob):
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    obj = unwind.Object(blob)
    tables = models(obj)
    children = verify_children(t)
    with LEDGER.open() as f:
        rows = [row for row in csv.DictReader(f, delimiter="\t") if row["size"] == "6"
                and not row["same_neighbour_attribution_inference"]
                and 0x3d05200 <= int(row["start_va"], 16) < 0x508dce0
                and int(row["start_va"], 16) not in (0x474ab60, 0x4ece870)]  # anyhow Debug
    require(len(rows) == 34, "cohort")

    def relative(p):
        k, sym, value = t.rela[p]
        require((k, sym) == (8, 0) and value in t.fde, "relative text reference")
        return value

    def resolve(a):
        if t.fde[a] - a == 6:
            return relative(slot(a, t.read(a, 6)))
        return a

    roles = {**PARTNERS, **dict(SLOTS.values())}
    relro = image.secs[".data.rel.ro"]
    got_section = image.secs[".got"]
    descriptors, records, bodies = {}, [], set()
    for row in rows:
        a = int(row["start_va"], 16)
        require(t.fde[a] == int(row["end_va"], 16) == a + 6 and not row["lsda_va"], "FDE")
        raw = t.read(a, 6)
        got = slot(a, raw)
        dest, role = SLOTS[got]
        require(relative(got) == dest, "GOT binding")
        field = 32 if role == "leaf" else 24
        refs = sorted(p for p, v in t.rela.items() if v == (8, 0, a))
        ds = [p - field for p in refs if relro["address"] <= p < relro["address"] + relro["size"]]
        require(ds and all(got_section["address"] <= p < got_section["address"] + got_section["size"] or p-field in ds for p in refs), "data xrefs")
        methods = []
        for d in ds:
            visit, fresh = relative(d+24), relative(d+32)
            writer, ctor = resolve(visit), resolve(fresh)
            name = roles[writer]
            model = tables[name]
            require(ctor in (0x141a020, 0x14196d0, 0x1419a60, 0x3d5e820), "constructor")
            require((field == 32 and fresh == a) or
                    (field == 24 and visit == a and name == role), "selected slot")
            header = t.read(d, 24)
            require(header[8:] == bytes.fromhex(model["header"])[8:] and d+8 not in t.rela
                    and d+16 not in t.rela, "receiver layout")
            bad = bytearray(header)
            bad[8] ^= 1
            require(bad[8:] != bytes.fromhex(model["header"])[8:], "layout control")
            descriptors[hex(d)] = dict(header=header.hex(), model=name,
                drop=hex(relative(d)) if d in t.rela else None, visit=hex(visit), fresh=hex(fresh),
                writer=hex(writer), constructor=hex(ctor))
            methods.append(model["methods"][field])
        for method in methods:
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
            require((not passes) if i < 2 else (passes and slot(a, mutated) != got), "bit control")
        records.append(dict(start=a, end=a+6, source_offset=0, role=role, target_hex=raw.hex(),
            source_body_sha256=sha(code), target_body_sha256=sha(raw), comparison=metrics,
            relocations=masks, field=field, got=hex(got), destination=hex(dest),
            incoming=list(map(hex, refs)), descriptors=list(map(hex, ds)),
            symbols=sorted({m["name"] for m in methods}), cie=target["cie"].hex(),
            cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(), unwind=result))
    require(len(descriptors) == 112, "descriptor count")
    body, = bodies
    return body, dict(target_sha256=SHA, object_sha256=sha(blob), ledger_sha256=sha(LEDGER.read_bytes()),
                      models=tables, descriptors=descriptors, children=children, records=records)


CLOCK = 0x3d5e820
BUFFER = 0x141ad30
GOT = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df488: (0x160bee0, "Platform6detect"),
    0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
}
IV = 0x457ae0
RESUME = 0x63f0a50
COPY = 0x64df508
EDGES = {
    CLOCK: [0x64df480, 0x64df488, IV, IV+16, BUFFER, COPY, 0x64df490, 0x64df4a0, RESUME],
    BUFFER: [0x64df498, 0x64df480, COPY, 0x64df498],
}


def clock(objects, doc):
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with LEDGER.open() as f:
        row, = (row for row in csv.reader(f, delimiter="\t") if row[0] == hex(CLOCK))
    require(row[1:4] == [hex(CLOCK+298), "298", "0x306038"] and not row[-1], "clock residual")
    require(image.fdes[CLOCK]["lsda"] == 0x306038, "LSDA VA")
    slots = sorted(p for p, v in t.rela.items() if v == (8, 0, CLOCK))
    ds = [p-32 for p in slots if hex(p-32) in doc["descriptors"]]
    require(len(ds) == 12 and all(doc["descriptors"][hex(d)]["model"] == "packed_time"
            and t.rela[d+24] == (8, 0, 0x3d5e950) for d in ds), "clock xrefs")
    imports = image.secs[".rela.plt"]
    p = imports["offset"]
    stub = t.read(RESUME, 6)
    resume_slot = slot(RESUME, stub)
    sym, = [info >> 32 for addr, info, add in struct.iter_unpack("<QQq", t.b[p:p+imports["size"]])
            if addr == resume_slot and info & 0xffffffff == 7]
    require(t.dyn(sym) == "_Unwind_Resume", "PLT")
    parsed = [unwind.Object(b) for b in objects.values()]
    funcs = {}
    for obj in parsed:
        for names, sc, off, size in obj.functions():
            if "packed" in names or any("5clock8buffered" in x for x in names):
                a = CLOCK if "packed" in names else BUFFER
                require(a not in funcs and off == 0 and size == t.fde[a]-a, "function")
                funcs[a] = (obj, sc, names, size)
    records = {}
    for a, dests in EDGES.items():
        obj, sc, names, size = funcs[a]
        code, spans = obj.body(sc, 0, size)
        raw = t.read(a, size)
        masks, bindings = [], []
        for (q, (kind, idx, add)), dest in zip(sorted(obj.relocations(sc).items()), dests, strict=True):
            n, _, section, _, _ = obj.syms[idx]
            symbol = obj.text(n) or obj.section_name(section)
            info = dict(symbol=symbol, destination=hex(dest), operand=raw[q:q+4].hex())
            require(code[q:q+4] == bytes(4) and add == (12 if dest == IV+16 else -4), "addend")
            if dest in GOT or dest == COPY:
                require(kind == 9 and code[q-2:q] == b"\xff\x15", "GOT call")
                if dest == COPY:
                    k, s, v = t.rela[dest]
                    require((k, v) == (6, 0) and t.dyn(s) == symbol == "memcpy", "memcpy")
                else:
                    target, label = GOT[dest]
                    require(t.rela[dest] == (8, 0, target) and label in symbol, "GOT role")
                    info["target"] = hex(target)
            elif dest in (IV, IV+16):
                require(kind == 2 and symbol.startswith("anon."), "IV load")
                val, = [o.section(j)[pos:pos+32] for o in parsed for ns, _, j, pos, _ in o.syms
                        if 0 < j < len(o.sh) and o.text(ns) == symbol]
                require(val == t.read(IV, 32), "IV bytes")
                info["literal"] = val[add+4:add+20].hex()
            else:
                require(kind == 4 and code[q-1] == 0xe8, "PLT call")
                if dest == RESUME:
                    require(symbol == "_Unwind_Resume", "resume")
                    info.update(stub=stub.hex(), slot=hex(resume_slot))
                else:
                    require(symbol.removeprefix(".text.") in funcs[BUFFER][2], "buffer call")
            require(a+q+4+struct.unpack_from("<i", raw, q)[0] == dest, "operand")
            masks.append(dict(offset=q, width=4, kind=kind, addend=add))
            bindings.append(info)
        require(spans == tuple((m["offset"], 4) for m in masks), "field spans")
        metrics = compare(code, raw, masks)
        require(metrics["relocation_qualified"], "clock comparison")
        for i in range(size):
            bad = bytearray(raw)
            bad[i] ^= 1
            passes = compare(code, bad, masks)["relocation_qualified"]
            q = next((q for q, w in spans if q <= i < q+w), None)
            if q is None:
                require(not passes, "stable bit control")
            else:
                dest = dests[spans.index((q, 4))]
                require(passes and a+q+4+struct.unpack_from("<i", bad, q)[0] != dest, "redirect control")
        frame, target = obj.frame(sc, 0), image.frame(a)
        require(unwind.cause(frame, target) == "equal", "clock unwind")
        require(unwind.cause(dict(frame, range=size-1), target) == "range", "short frame")
        if a == CLOCK:
            require(frame["lsda"] and unwind.cause(dict(frame, lsda=b""), target) != "equal", "LSDA")
        records[a] = dict(start=a, end=a+size, role="clock" if a == CLOCK else "buffer",
            target_hex=raw.hex(), target_body_sha256=sha(raw), source_body_sha256=sha(code),
            symbols=names, comparison=metrics, bindings=bindings, relocations=masks,
            cie=target["cie"].hex(), cfa=target["cfa"].hex(), personality=target["personality"],
            lsda=target["lsda"] and target["lsda"].hex(), unwind="equal")
        if a == CLOCK:
            records[a].update(source_offset=6, incoming=list(map(hex, slots)), descriptors=list(map(hex, ds)))
            body = code
        else:
            records[a]["source_hex"] = code.hex()
    doc["records"].append(records[CLOCK])
    doc["buffer"] = records[BUFFER]
    return body


def build_delta(records, bodies_sha, census_sha):
    src, ev = REL + "/bodies.bin", REL + "/census.json"
    windows = []
    _seen = set()
    for i, r in enumerate(records):
        a = r["start"]
        if a in _seen:
            raise ValueError("duplicate forwarder start: %#x" % a)
        _seen.add(a)
        require(r["comparison"]["relocation_qualified"], "qualified")
        label = ("packed-time leaf constructor" if a == CLOCK else
                 "leaf " + r["role"] + " forwarder to " + r["destination"])
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="abci", target="node115",
            start=a, end=r["end"], label=f"ABCI {label} ({a:#x})", evidence=ev,
            target_body_sha256=r["target_body_sha256"], source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE, matching STT_FUNC and CFI, descriptor and slot checked",
            source=dict(path=src, offset=r["source_offset"], length=r["end"]-a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def read_objects(root):
    return {p.name: p.read_bytes() for p in sorted(root.glob("clock.*.rcgu.o"))
            if ".clock." in p.name or ".blake3." in p.name}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "separate builds")
    blob = (args.first / "forward.o").read_bytes()
    objects = read_objects(args.first)
    require(objects == read_objects(args.second) and blob == (args.second / "forward.o").read_bytes(),
            "objects differ")
    body, doc = analyze(blob)
    body += clock(objects, doc)
    doc["objects"] = {k: sha(v) for k, v in objects.items()}
    for name, payload in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name)
    print("node115", SHA, "two builds identical")
    for r in doc["records"] + [doc["buffer"]]:
        m = r["comparison"]
        print(f"{r['start']:#x}..{r['end']:#x}", r["role"], m["raw_equal_bytes"], "raw",
              m["equal_non_relocation_bytes"], "stable", r["unwind"], r.get("destination", "-"))

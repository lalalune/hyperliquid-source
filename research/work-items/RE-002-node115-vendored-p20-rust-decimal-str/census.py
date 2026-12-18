"""Link rust_decimal 1.36.0 string-parser functions of node #115 to a rustc 1.95.0 build of the crate.

census.py                       verify the stored records against the captured node
census.py --write RLIB [RLIB2]  select from build.sh output (librust_decimal-*.rlib); RLIB2 must agree
census.py --register            also write this packet shard and pin its evidence digests
"""
from hashlib import sha256
import json
import re
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-vendored-p20-rdec-"
SHARD = "research/byte-windows/vendored-p20-rust-decimal.json"
DCOPY = "research/byte-windows/exact-copies-differing-callees.json"
REGION = (0x5C40000, 0x5C48000)
TARGETS = (0x5C422C0, 0x5C424A0, 0x5C424F0, 0x5C439C0, 0x5C439D0, 0x5C439F0,
           0x5C43A00, 0x5C43AE0, 0x5C43B00, 0x5C43B20, 0x5C43B40, 0x5C43C00, 0x5C43C20, 0x5C43C40)
PC = (2, 4)
GOT = (9, 41, 42)
ELF = ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py"


def digest(data):
    return sha256(data).hexdigest()


class Image:
    """The captured ELF: virtual-address reads and the complete .eh_frame FDE extents of .text."""

    def __init__(self):
        self.data = d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(digest(d) == NODE, "target digest")
        phoff, = struct.unpack_from("<Q", d, 32)
        phent, phnum = struct.unpack_from("<HH", d, 54)
        self.loads = []
        for i in range(phnum):
            t, _, off, va, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phent)
            if t == 1:
                self.loads.append((va, va + filesz, off))
        self.frames = runpy.run_path(str(ELF))["load_node115_elf"](d)[3]
        shoff, = struct.unpack_from("<Q", d, 40)
        shent, shnum = struct.unpack_from("<HH", d, 58)
        self.ptr = {}
        for i in range(shnum):
            _, t, _, _, off, size, _, _, _, ent = struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shent)
            if t == 4:
                for p in range(off, off + size, 24):
                    o, info, a = struct.unpack_from("<QQq", d, p)
                    if info & 0xFFFFFFFF == 8:
                        self.ptr[o] = a

    def at(self, va, n):
        for a, b, off in self.loads:
            if a <= va and va + n <= b:
                return self.data[off + va - a:off + va - a + n]
        return None

    def fde(self, a):
        return self.at(a, self.frames[a] - a)


def masked(body, offsets):
    b = bytearray(body)
    for o in offsets:
        b[o:o + 4] = bytes(4)
    return bytes(b)


def referent(image, a, o, addend, kind=2):
    """Virtual address that the field at offset o of the node function at a names; through the GOT slot for GOTPCREL."""
    v, = struct.unpack("<i", image.at(a + o, 4))
    t = a + o + v - addend
    return image.ptr.get(t) if kind in GOT else t


def datamask(data, offsets):
    """Read-only data with each relocated pointer and the length word after it zeroed (a &str or panic location)."""
    b = bytearray(data)
    for o in offsets:
        b[o:o + 16] = bytes(len(b[o:o + 16]))
    return bytes(b)


def parse(d):
    off, = struct.unpack_from("<Q", d, 40)
    es, n = struct.unpack_from("<HH", d, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", d, off + i * es) for i in range(n)]
    st = next(s for s in sh if s[1] == 2)
    sb = sh[st[6]][4]
    syms = []
    for i in range(st[5] // 24):
        nm, info, _, sx, val, size = struct.unpack_from("<IBBHQQ", d, st[4] + 24 * i)
        o = sb + nm
        syms.append((d[o:d.index(b"\0", o)].decode("utf8", "replace"), info, sx, val, size))
    rel = {}
    for s in sh:
        if s[1] == 4:
            rel[s[7]] = [(o, i >> 32, i & 0xFFFFFFFF, a) for o, i, a in
                         (struct.unpack_from("<QQq", d, p) for p in range(s[4], s[4] + s[5], 24))]
    return dict(sym=syms, rel=rel, sh=sh, d=d)


def section(ob, i):
    s = ob["sh"][i]
    return bytes(s[5]) if s[1] == 8 else ob["d"][s[4]:s[4] + s[5]]


def members(path):
    """ELF members of an rlib archive."""
    d = Path(path).read_bytes()
    require(d[:8] == b"!<arch>\n", "rlib")
    pos = 8
    while pos + 60 <= len(d):
        size = int(d[pos + 48:pos + 58])
        b = d[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if b[:4] == b"\x7fELF":
            yield parse(b)


def dataref(ob, sx, start, n):
    """(masked bytes, relocated offsets) of up to n bytes of a data section from start."""
    data = section(ob, sx)[start:start + n]
    offsets = [o - start for o, _, _, _ in ob["rel"].get(sx, []) if start <= o < start + len(data)]
    return datamask(data, offsets), offsets


def functions(rlib):
    """Every function of the rlib: key -> (symbol, body, [(offset, kind, addend, (sort, referent))])."""
    objs, out, names = list(members(rlib)), {}, {}
    for oi, ob in enumerate(objs):
        for k, (nm, info, sx, val, size) in enumerate(ob["sym"]):
            if info & 15 == 2 and size and 0 < sx < len(ob["sh"]) and ob["sh"][sx][2] & 4:
                out[(oi, k)] = (nm, section(ob, sx)[val:val + size], sx, val, size)
                if info >> 4 == 1:
                    names[nm] = (oi, k)
    funcs = {}
    for oi, ob in enumerate(objs):
        at = {(v[2], v[3]): key for key, v in out.items() if key[0] == oi}
        for key, (nm, body, sx, val, size) in ((k, v) for k, v in out.items() if k[0] == oi):
            rels = []
            for o, sym, kind, add in ob["rel"].get(sx, []):
                if not val <= o < val + size:
                    continue
                sn, sinfo, ssx, sval, ssize = ob["sym"][sym]
                if sinfo & 15 == 3:
                    ref = ("function", at[(ssx, add + 4)]) if (ssx, add + 4) in at else \
                        ("data", dataref(ob, ssx, add + 4, 32))
                elif sinfo & 15 == 2 and ssx:
                    ref = ("function", at.get((ssx, sval)))
                elif ssx:
                    ref = ("data", dataref(ob, ssx, sval, min(ssize or 32, 32)))
                else:
                    ref = ("global", (names[sn], sn)) if sn in names else ("external", sn)
                rels.append((o - val, kind, add, ref))
            funcs[key] = (nm, body, sorted(rels))
    return funcs


def stem(symbol):
    """Legacy-mangled path without its crate hash."""
    return re.sub(r"17h[0-9a-f]{16}E$", "", symbol)


def link(image, funcs, labels):
    """Candidate compiled functions per node FDE of REGION, refined until every field agrees."""
    nodes = sorted(a for a in image.frames if REGION[0] <= a < REGION[1])
    bylen = {}
    for key, (_, body, _) in funcs.items():
        bylen.setdefault(len(body), []).append(key)
    cand = {}
    for a in nodes:
        nb = image.fde(a)
        cand[a] = {k for k in bylen.get(len(nb), ()) if
                   masked(funcs[k][1], [r[0] for r in funcs[k][2]]) == masked(nb, [r[0] for r in funcs[k][2]])}

    def agrees(a, key):
        for o, kind, add, (sort, x) in funcs[key][2]:
            if kind not in PC + GOT:
                return False
            t = referent(image, a, o, add, kind)
            if sort == "function" and (x is None or t not in cand or x not in cand[t]):
                return False
            if sort == "global" and not (t in cand and x[0] in cand[t]) and stem(x[1]) not in labels.get(t, ""):
                return False
            if sort == "data" and datamask(image.at(t, len(x[0])), x[1]) != x[0]:
                return False
        return True
    changed = True
    while changed:
        changed = False
        for a in nodes:
            bad = {k for k in cand[a] if not agrees(a, k)}
            if bad:
                cand[a] -= bad
                changed = True
    return cand


def select(rlib, registry):
    image = Image()
    funcs = functions(rlib)
    windows = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}
    cand = link(image, funcs, {a: w["label"] for a, w in windows.items()})
    blob, offsets, records = bytearray(), {}, []
    for a in TARGETS:
        require(cand.get(a), "no linked candidate at %x" % a)
        keys = sorted(cand[a], key=lambda k: funcs[k][0])
        nm, body, rels = funcs[keys[0]]
        require(all(funcs[k][1] == body and [r[:3] for r in funcs[k][2]] == [r[:3] for r in rels] for k in keys),
                "equivalent candidates differ")
        fields = []
        for o, kind, add, (sort, x) in rels:
            t = referent(image, a, o, add, kind)
            if sort == "global":
                sort, x = ("function", x[0]) if t in cand and x[0] in cand[t] else ("external", x[1])
            f = dict(offset=o, width=4, kind=kind, addend=add, referent=t, link=sort)
            if sort == "function":
                cnm, cbody, crels = funcs[x]
                f.update(symbol=cnm, length=len(cbody), fields=[r[0] for r in crels],
                         masked_sha256=digest(masked(cbody, [r[0] for r in crels])))
            elif sort == "data":
                f.update(length=len(x[0]), masked=x[1], masked_sha256=digest(x[0]))
            else:
                f.update(symbol=x)
            if sort != "data":
                f["node_window"] = PREFIX + "%x" % t if t in TARGETS else windows[t]["id"] if t in windows else None
                require(f["node_window"], "referent %x of %x is neither registered nor selected" % (t, a))
            fields.append(f)
        off = offsets.setdefault(body, len(blob))
        if off == len(blob):
            blob += body
        target = image.fde(a)
        res = compare(body, target, fields)
        require(res["relocation_qualified"], "comparison at %x" % a)
        records.append(dict(
            id=PREFIX + "%x" % a, start=a, end=a + len(body), symbol=nm,
            equivalent_symbols=[funcs[k][0] for k in keys[1:]], source_offset=off,
            source_body_sha256=digest(body), target_body_sha256=digest(target),
            raw_equal_bytes=res["raw_equal_bytes"], replaces=windows[a]["id"] if a in windows else None,
            relocations=fields))
    return bytes(blob), dict(
        target_sha256=NODE, bodies_sha256=digest(bytes(blob)), crate="rust_decimal 1.36.0",
        totals=dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                    raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records)),
        records=records)


def verify(doc, blob):
    image = Image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    ids = {r["id"] for r in doc["records"]}
    node = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    starts = {w["start"]: w for w in node if w["id"] not in ids}
    checks = controls = end = 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and image.frames.get(a) == b, "complete disjoint FDE %x" % a)
        require(r["symbol"].startswith("_ZN12rust_decimal") and r["id"] == PREFIX + "%x" % a, "record %x" % a)
        end = b
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], image.fde(a)
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body")
        for f in r["relocations"]:
            t = referent(image, a, f["offset"], f["addend"], f["kind"])
            require(f["kind"] in PC and t == f["referent"], "referent %x+%x" % (a, f["offset"]))
            if f["link"] != "data":
                w = f["node_window"]
                require(w == PREFIX + "%x" % t and w in ids or t in starts, "linked window %s" % w)
            if f["link"] == "external":
                require(stem(f["symbol"]) in starts[t]["label"], "external referent %x named %s" % (t, f["symbol"]))
            if f["link"] == "function":
                node = image.fde(t)
                require(len(node) == f["length"] and digest(masked(node, f["fields"])) == f["masked_sha256"],
                        "callee body %x" % t)
                shifted = image.at(t + 16, f["length"])
                controls += digest(masked(shifted, f["fields"])) != f["masked_sha256"]
            elif f["link"] == "data":
                require(digest(datamask(image.at(t, f["length"]), f["masked"])) == f["masked_sha256"], "data %x" % t)
                controls += digest(datamask(image.at(t + 8, f["length"]), f["masked"])) != f["masked_sha256"]
            checks += 1
        res = compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
    t = doc["totals"]
    require((t["fdes"], t["bytes"], t["raw_equal_bytes"]) == (
        len(doc["records"]), sum(r["end"] - r["start"] for r in doc["records"]),
        sum(r["raw_equal_bytes"] for r in doc["records"])), "totals")
    require(controls == checks - sum(f["link"] == "external" for r in doc["records"] for f in r["relocations"]),
            "a shifted referent was accepted")
    return dict(t, linked_fields=checks, shifted_controls_rejected=controls)


def windows(doc, prior):
    rows = []
    for i, r in enumerate(doc["records"]):
        w = dict(
            id=r["id"], label="rust_decimal 1.36.0 " + r["symbol"], component="foundation",
            dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 release build of rust_decimal 1.36.0 with overflow checks; call graph linked",
            boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
            evidence=REL + "/census.json",
            relocations=dict(path=REL + "/census.json", pointer=["records", i, "relocations"]))
        if r["replaces"]:
            w["prior_candidate"] = prior[r["replaces"]]
        rows.append(w)
    return rows


def register(doc):
    """Write the shard, move replaced copy windows into prior_candidate and pin the evidence."""
    path = ROOT / "research/byte-windows.json"
    index = json.loads(path.read_text())
    gone = {r["replaces"] for r in doc["records"] if r["replaces"]}
    dc = json.loads((ROOT / DCOPY).read_text())
    prior = {w["id"]: w for w in dc["windows"] if w["id"] in gone}
    require(set(prior) == gone, "replaced windows live in " + DCOPY)
    dc["windows"] = [w for w in dc["windows"] if w["id"] not in gone]
    rows = windows(doc, prior)
    others = [(w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
              if w["target"] == "node115" and not w["id"].startswith(PREFIX) and w["id"] not in gone]
    for w in rows:
        require(all(e <= w["start"] or s >= w["end"] for s, e in others), "overlap " + w["id"])
    if gone:
        (ROOT / DCOPY).write_text(json.dumps(dc, separators=(",", ":"), ensure_ascii=False) + "\n")
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n")
    if SHARD not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [SHARD])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(index, separators=(",", ":")) + "\n")
    print("registered", len(rows), "windows in", SHARD, "replacing", sorted(gone))


def main(argv):
    if argv[:1] == ["--write"]:
        registry = load_registry(ROOT)
        results = [select(b, registry) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n")
        print(len(results), "agreeing builds")
    doc = json.loads((HERE / "census.json").read_text())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes())))
    if argv[:1] == ["--register"]:
        register(doc)


if __name__ == "__main__":
    main(sys.argv[1:])

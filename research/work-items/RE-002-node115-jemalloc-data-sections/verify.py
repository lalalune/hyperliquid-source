#!/usr/bin/env python3
"""Bind the tikv-jemalloc-sys 0.6.1 .data.rel.ro and .data output of node #115 to the jemalloc source link and register the uncovered runs.

Usage: python3 verify.py --jemalloc-dir OUT --toolchain BIN            rebuild with RE-002-node115-jemalloc-source-link and check committed files
       python3 verify.py --jemalloc-dir OUT --toolchain BIN --write    rebuild and write them
       python3 verify.py                                               check the committed files against #115 and the registry only
OUT and BIN are the arguments of RE-002-node115-jemalloc-source-link/rebuild.py (see README).
"""
import argparse
import hashlib
import io
import json
import runpy
import tempfile
from collections import Counter
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LINK = HERE.with_name("RE-002-node115-jemalloc-source-link")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/data-windows/dep-native-libraries-jemalloc-data-sections.json"
SECTIONS = (".data.rel.ro", ".data")
REL = lambda p: p.relative_to(ROOT).as_posix()


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def node():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == TARGET, "target digest")
    elf = ELFFile(io.BytesIO(raw))
    dyn = dict()
    for name in (".rela.dyn", ".rela.plt"):
        for r in elf.get_section_by_name(name).iter_relocations():
            dyn.setdefault(r["r_offset"], []).append((r["r_info_type"], r["r_addend"]))
    return elf, dyn


def section_bytes(elf, va, n):
    for s in elf.iter_sections():
        if s["sh_type"] != "SHT_NOBITS" and s["sh_addr"] <= va and va + n <= s["sh_addr"] + s["sh_size"]:
            return s.name, s.data()[va - s["sh_addr"]:va - s["sh_addr"] + n]
    raise ValueError("no section for %#x" % va)


def other_windows():
    out = []
    files = [ROOT / "research/data-windows.json"] + sorted((ROOT / "research/data-windows").glob("*.json"))
    for f in files:
        if f == SHARD:
            continue
        for w in json.loads(f.read_text()).get("data_windows", []):
            out.append((w["address"], w["address"] + w["size"], w["id"]))
    return sorted(out)


def link(args, tmp):
    """Run the source link up to its placement of every live input section and bind each pointer field of the data inputs."""
    R = runpy.run_path(str(LINK / "rebuild.py"))
    db = R["db"]
    rows = R["inputs"]()
    raw = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    elf = ELFFile(io.BytesIO(raw))
    frames = {r["start"]: r for r in db.prior.fde_extents(raw)[1] if r["section"] == ".text"}
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    linked, objects, groups, merged, fingerprint = R["probe"](args.jemalloc_dir.resolve(), tmp)
    require(fingerprint == "b3ce3cc5d89f7cac26ea39d007dfa90d8dcea27ebfe9646f2f95b3744cb824e5", "live input digest")
    placed, reverse, shift = R["text_locations"](objects, groups[".text"], rows, frames)
    plt, got, relative = db.prior.imports(elf)
    locations, areas, tp = R["data_locations"](elf, linked, groups, objects, placed, relative, shift, ro, rb)
    pools, fragments, ranges = R["merge_addresses"](linked, merged, ro, rb)
    helpers, report = R["witnesses"](args.toolchain.resolve(), plt, relative, frames, ranges, text, base, ro, rb)
    public = db.symbol_locations(objects, locations)
    slots = db.got_slots(elf, relative)
    pieces = []
    for name in SECTIONS:
        for _, u, i in groups[name]:
            obj = objects[u]
            fields = []
            for off, kind, (sym, _, owner, value), addend in obj.relocations(i):
                require(kind == 1, "R_X86_64_64 only in %s %s" % (u, obj.names[i]))
                if owner and obj.sec[owner][2] & 16:
                    # Data fields name the merged section itself; the fragment starts at symbol value + addend.
                    value, addend = value + addend, 0
                dest, how = db.bind(u, obj, sym, owner, value, kind, 0, locations, public, pools, helpers, plt, got, slots)
                fields.append(dict(offset=off, addend=dest + addend, how=how, symbol=sym or obj.names[owner]))
            pieces.append(dict(section=name, member=u, input=obj.names[i], address=locations[u, i], size=obj.sec[i][5],
                               source=obj.data(i), fields=fields))
    return pieces, areas


def runs(pieces, others):
    """Maximal runs of the placed sections that no other data window covers."""
    out = []
    for name in SECTIONS:
        ps = sorted((p for p in pieces if p["section"] == name), key=lambda p: p["address"])
        a, b = ps[0]["address"], ps[-1]["address"] + ps[-1]["size"]
        cuts = sorted((max(a, w[0]), min(b, w[1])) for w in others if w[0] < b and a < w[1])
        cur = a
        for lo, hi in cuts + [(b, b)]:
            if lo > cur:
                out.append((name, cur, lo))
            cur = max(cur, hi)
    return out


def analyze(pieces, elf, dyn, others):
    for p in pieces:
        img = bytes(p["source"])
        for f in p["fields"]:
            require(img[f["offset"]:f["offset"] + 8] == bytes(8), "zero slot in object")
            require(dyn.get(p["address"] + f["offset"]) == [(8, f["addend"])], "RELATIVE addend %s+%#x" % (p["input"], f["offset"]))
        require(section_bytes(elf, p["address"], p["size"])[1] == img, "file bytes " + p["input"])
    rows = []
    for name, a, b in runs(pieces, others):
        sec, body = section_bytes(elf, a, b - a)
        require(sec == name, "section")
        inside = [p for p in pieces if p["address"] < b and a < p["address"] + p["size"]]
        relocs = []
        for p in inside:
            for f in p["fields"]:
                o = p["address"] + f["offset"]
                if a <= o and o + 8 <= b:
                    relocs.append(dict(offset=o - a, width=8, kind=8, addend=f["addend"], how=f["how"], symbol=f["symbol"]))
                else:
                    require(o + 8 <= a or o >= b, "slot cut by a window edge")
        require(sorted(o - a for o in dyn if a <= o < b) == [r["offset"] for r in relocs], "other dynamic relocations in %#x..%#x" % (a, b))
        fill = b - a - sum(min(b, p["address"] + p["size"]) - max(a, p["address"]) for p in inside)
        rows.append(dict(section=name, start=a, end=b, inputs=[dict(member=p["member"], input=p["input"], address=hex(p["address"]),
                    size=p["size"]) for p in inside], alignment_fill=fill, relocations=relocs, body=body))
    return rows


def records(rows, areas, pieces):
    blob, out, fill = bytearray(), [], []
    for r in rows:
        if not r["inputs"]:
            require(r["body"] == bytes(len(r["body"])), "fill-only run is zero")
            fill.append(dict(section=r["section"], address=hex(r["start"]), size=r["end"] - r["start"]))
            continue
        kind = "relro" if r["section"] == ".data.rel.ro" else "data"
        out.append(dict(id="node115-jemalloc-%s-%x" % (kind, r["start"]), section=r["section"], address=r["start"],
                        size=r["end"] - r["start"], offset=len(blob), body_sha256=digest(r["body"]), inputs=r["inputs"],
                        alignment_fill=r["alignment_fill"], relocations=r["relocations"]))
        blob.extend(r["body"])
    summary = dict()
    for n in SECTIONS:
        mine = [p for p in pieces if p["section"] == n]
        summary[n] = dict(first=hex(areas[n]["first"]), end=hex(areas[n]["end"]), inputs=len(mine),
                          fields=sum(len(p["fields"]) for p in mine), link_sha256=areas[n]["sha256"])
    return dict(target_sha256=TARGET, sections=summary, windows=out, alignment_fill_runs=fill,
                compiled_bin_sha256=digest(bytes(blob))), bytes(blob)


def shard(rep):
    rows = []
    for i, w in enumerate(rep["windows"]):
        names = sorted(set(x["member"] for x in w["inputs"]))
        label = "tikv-jemalloc-sys 0.6.1 (jemalloc 5.3.0-1-ge13ca993) %s run %#x (%d B, %d input sections of %s)" % (
            w["section"], w["address"], w["size"], len(w["inputs"]), ", ".join(names))
        rows.append(dict(id=w["id"], target="node115", component="foundation", dependency="native-libraries", label=label,
                         section=w["section"], address=w["address"], size=w["size"], target_body_sha256=w["body_sha256"],
                         source=dict(path=REL(HERE / "compiled.bin"), encoding="binary", offset=w["offset"], length=w["size"],
                                     body_sha256=w["body_sha256"]),
                         source_kind="GCC 13.3 libjemalloc_pic.a input sections placed by RE-002-node115-jemalloc-source-link (rust-lld probe link)",
                         boundary_basis="Part of the jemalloc %s output (placed input sections, compared byte for byte) that no earlier data window covers; every R_X86_64_64 field of the objects is R_X86_64_RELATIVE in #115 with the addend the source link computes" % w["section"],
                         evidence=REL(HERE / "records.json"), relocations=dict(path=REL(HERE / "records.json"), pointer=["windows", i, "relocations"])))
    return (json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=1) + "\n").encode()


def offline():
    elf, dyn = node()
    rep = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    blob = (HERE / "compiled.bin").read_bytes()
    require(digest(blob) == rep["compiled_bin_sha256"], "compiled.bin")
    others = other_windows()
    n = 0
    for w in rep["windows"]:
        a, b = w["address"], w["address"] + w["size"]
        body = blob[w["offset"]:w["offset"] + w["size"]]
        require(section_bytes(elf, a, w["size"]) == (w["section"], body) and digest(body) == w["body_sha256"], "bytes " + w["id"])
        require(sorted(o - a for o in dyn if a <= o < b) == [r["offset"] for r in w["relocations"]], "offsets " + w["id"])
        require(all(dyn[a + r["offset"]] == [(8, r["addend"])] for r in w["relocations"]), "addends " + w["id"])
        require(not any(x[0] < b and a < x[1] for x in others), "overlap " + w["id"])
        n = n + len(w["relocations"])
    for r in rep["alignment_fill_runs"]:
        a = int(r["address"], 16)
        require(section_bytes(elf, a, r["size"]) == (r["section"], bytes(r["size"])) and not any(o for o in dyn if a <= o < a + r["size"]), "fill " + r["address"])
    require(SHARD.read_bytes() == shard(rep), "shard drift")
    return dict(windows=len(rep["windows"]), bytes=sum(w["size"] for w in rep["windows"]), relocations=n)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jemalloc-dir", type=Path)
    p.add_argument("--toolchain", type=Path)
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    if a.jemalloc_dir is None:
        print("offline", offline())
        return
    elf, dyn = node()
    with tempfile.TemporaryDirectory() as tmp:
        pieces, areas = link(a, Path(tmp))
    rows = analyze(pieces, elf, dyn, other_windows())
    rep, blob = records(rows, areas, pieces)
    for n, s in rep["sections"].items():
        print("%s %s..%s: %d input sections, %d R_X86_64_64 fields, each R_X86_64_RELATIVE in #115 with the linked addend; file bytes equal" % (
            n, s["first"], s["end"], s["inputs"], s["fields"]))
    for w in rep["windows"]:
        print("  window %s %s %#x %d B, %d inputs, %d relocations %s, fill %d" % (w["id"], w["section"], w["address"], w["size"],
              len(w["inputs"]), len(w["relocations"]), dict(Counter(r["how"] for r in w["relocations"])), w["alignment_fill"]))
    print("uncovered runs with input bytes (windows): %d, %d B; zero alignment-fill runs between earlier windows (not registered): %d, %d B" % (
        len(rep["windows"]), sum(w["size"] for w in rep["windows"]), len(rep["alignment_fill_runs"]), sum(r["size"] for r in rep["alignment_fill_runs"])))
    outs = {HERE / "compiled.bin": blob, HERE / "records.json": (json.dumps(rep, indent=1) + "\n").encode(), SHARD: shard(rep)}
    for path, raw in outs.items():
        if a.write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    print("OK")


if __name__ == "__main__":
    main()

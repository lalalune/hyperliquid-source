"""Place #115 alloc insert_mut calls via adjacent growth slots and separate callers."""
import argparse
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
G = runpy.run_path(str(HERE.parent / "RE-002-node115-vecdeque-growth-link" / "rebuild.py"))
A, C, require, digest = [G[k] for k in ("A", "C", "require", "digest")]
PAIRS = "RE-001-node115-l1map-pairs"
PROFILE = "e4b2715ce09aa08f26bbc033ed6caa5fbed1a21ddbca363e4bac2c9043fa59a9"
BRACKETS = (
    (0x24ba080, (0x24ba180, 0x24ba2b0), 0x24ba3c0),
    (0x24bb380, (0x24bb490,), 0x24bb5a0),
    (0x24bba70, (0x24bbb80,), 0x24bbc90),
    (0x24bd600, (0x24bd710,), 0x24bd820),
    (0x24beb50, (0x24bec60, 0x24bed70), 0x24beea0),
    (0x24bf8d0, (0x24bfa00, 0x24bfb10), 0x24bfc20),
    (0x45481a0, (0x45482c0,), 0x45483d0),
    (0x454a910, (0x454aa20,), 0x454aea0),
    (0x454b460, (0x454b590,), 0x454b6a0),
    (0x454c290, (0x454c3d0,), 0x454c4e0),
    (0x454cba0, (0x454ccc0,), 0x454cdd0),
    (0x454cdd0, (0x454d010,), 0x454d120),
)
# These disjoint callers inside the bracketing intervals reuse previously allocated slots.
REUSED = {0x454ab30, 0x454ac30, 0x454ad70, 0x454cf00}
THIRD = (0x57e9f40, 0x57ea840, 0x57eb220, 0x57eddb0, 0x57ee100, 0x57eed70, 0x57ef0c0)
WITNESS = {0x24: 0x24b9e30, 0x45: 0x454cf00, 0x57: THIRD[0]}
UPGRADES = {0x24bb490, 0x24bbb80, 0x454aa20, 0x454ccc0, 0x57ee9e0}
MEASURED = {v for _, inside, _ in BRACKETS for v in inside} - {0x24ba180, 0x24bed70} | {0x57ee9e0}


def source(root, objects, prior):
    doc = (root / "linked-comparison.json").read_bytes()
    data = json.loads(doc)
    bodies = (root / "helpers.bin").read_bytes()
    require(data["target_sha256"] == A["TARGET"] and data["helpers_sha256"] == digest(bodies),
            "L1Map evidence")
    rows = {r["start"]: r for r in data["records"] if r["start"] in UPGRADES}
    name, = {r["symbol"] for r in rows.values()}
    require(rows.keys() == UPGRADES and "10insert_mut17h" in name, "L1Map queue symbol")
    definitions = []
    for path in sorted(objects.glob("probe.probe.*.rcgu.o")):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for s in obj.syms:
            if s[1] == 2 and s[2] and s[0].split(".llvm.")[0] == name:
                definitions.append((obj, s))
    (obj, sym), = definitions
    raw = obj.symbol_bytes(sym)
    fs = prior["helper_fields"](obj, sym)
    require(len(raw) == 271 and raw == obj.section(sym[2]), "complete insert_mut section")
    for r in rows.values():
        pos = r["source_offset"]
        require(fs == r["relocations"] and raw == bodies[pos:pos+271]
                and digest(raw) == r["source_body_sha256"], "original source")
    fields = [(f["offset"], f["kind"], f["addend"], f["symbol"]) for f in fs]
    require([k for p, k, a, n in fields] == [9, 4, 4, 2, 2, 9] and
            "4grow17h" in fields[0][3] and "9wrap_copy17h" in fields[1][3] == fields[2][3] and
            fields[5][3].endswith("9panic_fmt"), "compiler call roles")
    return obj, sym, raw, fields, rows, digest(doc)


def place(v, raw, fields, slots):
    out = bytearray(raw)
    for (p, k, a, name), q in zip(fields, slots, strict=True):
        require(a == -4 and raw[p:p+4] == bytes(4), "relocation addend")
        struct.pack_into("<i", out, p, q + a - v - p)
    return bytes(out)


def generate(root, objects, prior, image):
    require(digest(image) == A["TARGET"], "node #115 target")
    obj, sym, raw, fields, original, parent_hash = source(root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {f["start"]: f for f in prior["PREV"]["fde_extents"](image)[1] if f["section"] == ".text"}
    read = lambda v, n: prior["read_va"](image, v, n)
    body = lambda v: read(v, frames[v]["end"] - v)
    census = (A["COLL"] / "census.json").read_bytes()
    growth = {r["start"]: r for r in json.loads(census)["windows"] if "4grow17h" in r["source_symbol"]}
    anchors = (G["HERE"] / "linked-comparison.json").read_bytes()
    base = json.loads(anchors)
    require(base["target_sha256"] == A["TARGET"] and digest(census) == base["census_sha256"], "growth proof")
    memmove = base["fixed_bindings"]["memmove"]
    refs = [s for p, k, a, s in obj.rels(sym[2])]
    wrap, message, location = refs[1], obj.section(refs[3][2]), obj.section(refs[4][2])
    (off, kind, add, path), = obj.rels(refs[4][2])
    filename = obj.section(path[2])
    require(refs[1] == refs[2] and (off, kind, add) == (0, 1, 0) and
            struct.unpack("<QQII", location) == (0, len(filename)-1, 2431, 9), "panic Location")
    copies = [(p, k, a, prior["name"](obj, s)) for p, k, a, s in obj.rels(wrap[2])]
    require(len(copies) == 9 and all(k == 9 and name == "memmove" for _, k, _, name in copies),
            "wrap_copy references")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    sites = {}

    def site(v):
        require(v not in MEASURED, "measured FDE as GOT witness")
        if v not in sites:
            b = body(v)
            ins = list(md.disasm(b, v))
            require(ins[-1].address + ins[-1].size == frames[v]["end"], "complete witness FDE")
            x, = [x for x in ins if x.address < v+82 and x.mnemonic == "call" and x.bytes[:2] == b"\xff\x15"]
            q = x.address + x.size + x.disp
            require(links[q] in frames, "relative GOT entry")
            sites[v] = dict(length=len(b), sha256=digest(b), call=x.address-v, growth_slot=q, callee=links[q])
        return sites[v]["growth_slot"]

    def sibling(v):
        q = site(v)
        b = body(v)
        slots = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, name in fields]
        require(place(v, raw, fields, slots) == b, "disjoint sibling shape")
        first, w, w2, text, loc, panic = slots
        require(q == first and w == w2 and links[panic] in frames, "sibling calls")
        require(place(w, obj.symbol_bytes(wrap), copies, [memmove]*len(copies)) == body(w),
                "complete wrap_copy")
        require(read(text, len(message)) == message and read(loc+8, 16) == location[8:]
                and read(links[loc], len(filename)) == filename, "complete bounds data")
        sites[v].update(wrap_copy=w, wrap_sha256=digest(body(w)), message=text, location=loc,
                        file=links[loc], panic_slot=panic, panic=links[panic])
        return slots

    siblings = {key: sibling(v) for key, v in WITNESS.items()}
    require(len({s[-1] for s in siblings.values()}) == 1, "shared panic slot")
    order = {}
    for left, inside, right in BRACKETS:
        lo, hi = site(left), site(right)
        extent = sorted(t for t in frames if left < t < right)
        require([t for t in extent if t not in REUSED] == list(inside), "intervening FDEs")
        for t in set(extent) & REUSED:
            require(site(t) < lo, "previously allocated GOT entry")
        require(hi-lo == 8*(len(inside)+1), "GOT bracket width")
        for i, v in enumerate(inside, 1):
            if v in MEASURED:
                order[v] = lo + 8*i
    first = {q for v, q in order.items() if v >> 20 == 0x24} | {siblings[0x24][0]}
    third = {sibling(v)[0] for v in THIRD}
    require(len(first) == 8 and len(third) == 7 and third < first, "remaining growth alias")
    order[0x57ee9e0], = first - third
    require(order.keys() == MEASURED, "queue cohort")

    plans = {}
    for v, q in sorted(order.items()):
        ref = growth[links[q]]
        require(ref["bytes"] == 152 and digest(body(links[q])) == ref["target_body_sha256"] and
                ref["source_body_sha256"] == growth[links[siblings[0x24][0]]]["source_body_sha256"],
                "growth layout")
        bindings = [q] + siblings[v >> 20][1:]
        plans[v] = (place(v, raw, fields, bindings), bindings)
    archive = bytearray()
    records = []
    for v, (linked, bindings) in plans.items():
        native = body(v)
        require(linked == native and read(v+1, len(raw)) != linked, f"raw placement {v:x}")
        if v in original:
            require(digest(native) == original[v]["target_sha256"], "registered FDE")
        controls = []
        for i in range(len(bindings)):
            bad = bindings.copy()
            bad[i] += 8
            wrong = place(v, raw, fields, bad)
            controls.append(sum(a != b for a, b in zip(wrong, native)))
        require(all(controls), "unrejected control")
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        records.append(dict(id=f"node115-l1map-alloc-{v:x}", start=v, end=v+len(raw), length=len(raw),
                            registered=v in original, dependency="rust-alloc", source_symbol=sym[0],
                            fields=fields, bindings=bindings, witness=WITNESS[v >> 20], growth=links[bindings[0]],
                            method="alias complement" if v == 0x57ee9e0 else "bounded GOT order",
                            source_sha256=digest(raw), source_offset=0, offset=len(archive), sha256=digest(linked),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, native)), unwind=unwind,
                            wrong_binding_mismatches=sum(controls), wrong_per_reference=controls))
        archive.extend(linked)
    report = dict(target_sha256=A["TARGET"], target="node115", bytes=len(archive), linked_sha256=digest(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  parent_sha256=parent_hash, census_sha256=digest(census), anchors_sha256=digest(anchors),
                  brackets=BRACKETS, first_slots=sorted(first), third_slots=sorted(third), witnesses=sites)
    return {"source-code.bin": raw, "linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve() / PAIRS
    script = root / "rebuild.py"
    require(digest(script.read_bytes()) == PROFILE, "L1Map source replay")
    prior = runpy.run_path(str(script))
    with tempfile.TemporaryDirectory() as tmp, (C["ROOT"] / C["TARGET"]).open("rb") as fh:
        objects = args.objects or Path(tmp)
        if not args.objects:
            prior["build"](objects)
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(root, objects.resolve(), prior, image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

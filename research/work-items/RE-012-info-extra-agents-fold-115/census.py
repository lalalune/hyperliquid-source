"""RE-012 #3921. Compare the complete extraAgents fold in node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, q, relocs, resolve = (prior[k] for k in ("base", "q", "relocs", "resolve"))
sha, require = q["sha"], q["require"]
ALLOC, ERROR, FREE, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "FREE", "COPY", "RESUME"))
FOLD, READ, DROP, GET = 0x294A930, 0x2B7C650, 0x23124E0, 0x4716A30
WINDOW_PREFIX = "node115-info-extra-agents-fold-"
LABEL = "extraAgents row projection, name clone and optional UTC expiry in milliseconds"


def route(node):
    table = 0x6442D40
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if table <= a < table + 32}
    require(rel == {table: (8, 0x29EC2E0), table + 24: (8, 0x2979CB0)}, "poll bindings")
    raw = node.read(table, 32, ".data.rel.ro")
    require(struct.unpack("<QQQQ", raw) == (0, 48, 8, 0), "vtable layout")
    ins = {i.address: i for i in node.instructions(0x297EA50)}
    load, call = ins[0x297EAD2], ins[0x297EAEE]
    require(load.mnemonic == "lea" and load.address + load.size + load.disp == table
            and call.mnemonic == "call" and call.op_str == "qword ptr [rax + 0x18]", "poll site")
    edges = []
    for start, dest, sites in [
        (0x2979CB0, 0x29C6B90, [0x2979D18]),
        (0x29C6B90, 0x2A4F580, [0x29C6C0A, 0x29C73AE]),
        (0x2A4F580, READ, [0x2A4F6D1, 0x2A4F80C]),
        (READ, GET, [0x2B7C668]), (READ, FOLD, [0x2B7C71C]), (READ, DROP, [0x2B7C749]),
    ]:
        calls = [i for i in node.instructions(start) if i.mnemonic == "call" and i.op_str == hex(dest)]
        require([i.address for i in calls] == sites, "caller chain")
        edges.append(dict(caller=node.frame(start), target=hex(dest),
                          sites={hex(i.address): i.bytes.hex() for i in calls}))
    return dict(edges=edges, table=hex(table), raw=raw.hex(), relative=rel,
                poll=node.read(load.address, call.address + call.size - load.address, ".text").hex(),
                common=base["bindings"](node))


def trace(build, mode):
    obj = prior["objects"](build / mode)
    owner, reader = resolve(obj, "extra")
    refs = list(relocs(owner, reader.name))
    require(len(refs) == 7, "reader relocations")
    funcs = {}
    for idx, dest, fragment in [(0, GET, "IndexMap"), (3, FOLD, "4fold17"), (5, DROP, "drop_in_place")]:
        off, kind, name, add, _ = refs[idx]
        require(fragment in name and kind == 4 and add == -4 and reader.data()[off-1] == 232, "reader calls")
        funcs[dest] = name, *resolve(obj, name, owner)
    funcs[READ] = "extra", owner, reader
    return funcs


def split_frame(build, node, body, fields):
    # In the larger CGU partition the reader calls an outlined Vec collector.
    obj = prior["objects"](build / "split")
    e, reader = resolve(obj, "extra")
    _, collect = relocs(e, reader.name)
    require(len(reader.data()) == 77 and "SpecFromIter" in collect[2], "split reader")
    owner, collector = resolve(obj, collect[2], e)
    fold, = [r for r in relocs(owner, collector.name) if "4fold17" in r[2]]
    require(len(collector.data()) == 265 and fold[1] == 4 and fold[3] == -4, "outlined collect")
    elf, sec = resolve(obj, fold[2], owner)
    require(body == sec.data() and [r[:4] for r in relocs(elf, sec.name)] == [
        (r["offset"], r["kind"], r["symbol"], r["addend"]) for r in fields], "split object")
    frame = base["unwind"](node, elf, sec, FOLD)
    require(frame["target_cfi"] == frame["cfi"], "split CFI padding")
    print("split build matches fold, relocations, CFI and LSDA")
    return dict(reader=reader.data().hex(), collector=collector.data().hex(),
                collect_edge=collect[:4], fold_edge=fold[:4], body_sha256=sha(body), unwind=frame)


def census(build):
    node = q["Image"](q["NODE"])
    funcs = trace(build, "rows")
    name, e, s = funcs[FOLD]
    body = s.data()
    row = base["compare"](node, e, s, FOLD, (525, name, [ALLOC, COPY, ERROR, RESUME]))
    require(row["unwind"]["sites"] == [[0, 488, 0, 0], [488, 14, 504, 0], [502, 23, 0, 0]], "cleanup")
    split = split_frame(build, node, body, row["fields"])
    require(row["unwind"]["cfi"] == split["unwind"]["cfi"] + "00000000", "three-unit CFI")
    mask = {r["offset"] + j for r in row["fields"] for j in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), body, strict=True)))]
    require(matches == [FOLD], "nonunique projection")
    print("single-start same-size FDEs", len(matches), "/", len(spans))
    # Date sentinel, nonnegative clamp, input stride, output stride.
    controls = {}
    for site, offset in [(0x294AA94, 0), (0x294AA0E, 2), (0x294AA51, 3), (0x294AA4D, 3)]:
        ins, = [i for i in node.instructions(FOLD) if i.address == site]
        pos = site - FOLD + offset
        changed = bytearray(body)
        changed[pos] ^= 1
        require(offset < ins.size and pos not in mask and
                base["place"](FOLD, changed, row["fields"]) != node.code(FOLD), "accepted mutation")
        controls[hex(site)] = dict(op=ins.mnemonic, args=ins.op_str, raw=ins.bytes.hex(), flip=offset)
    alt, other, sec = trace(build, "direct")[FOLD]
    refs = [r[:4] for r in relocs(other, sec.name)]
    require(refs == [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in row["fields"]],
            "control relocation drift")
    placed = base["place"](FOLD, sec.data(), row["fields"])
    diff = [i for i, (x, y) in enumerate(zip(placed, node.code(FOLD), strict=True)) if x != y]
    require(len(diff) == 93, "direct expression control")
    print("direct expression", len(placed), "bytes,", len(diff), "placed differences")
    drop, owner, d = funcs[DROP]
    helper = base["compare"](node, owner, d, DROP, (120, drop, [FREE, FREE]))
    gaps = {}
    for va, size in [(READ, 276), (GET, 746)]:
        sym, elf, part = funcs[va]
        require(len(part.data()) == size != len(node.code(va)), "unexpected caller or lookup extent")
        gaps[hex(va)] = dict(fde=node.frame(va), symbol=sym, raw=part.data().hex(), target=node.code(va).hex(),
                             fields=[r[:4] for r in relocs(elf, part.name)])
        print(hex(va), size, "vs", len(node.code(va)), "unmatched")
    row.update(start=FOLD, end=FOLD+len(body), label=LABEL, symbol=name, source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=list(map(hex, matches)))
    locks = [HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness",
             ROOT / "src/node115-alt-trading-action-serialize"]
    files = [root / file for root in locks for file in ("Cargo.toml", "Cargo.lock")]
    files.extend([HERE / "rows.rs", HERE / "build.sh", HERE.parent / "RE-012-info-margin-rows-115/top.rs",
                  Path(prior["__file__"]), Path(base["__file__"])])
    doc = dict(target_sha256=q["SHA"], records=[row], route=route(node), mutations=controls, gaps=gaps,
               uncredited_cleanup=helper, split=split, direct=dict(symbol=alt, raw=sec.data().hex(), fields=refs,
                                                     placed=placed.hex(), differences=diff),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), body


ROOTS = {FOLD: LABEL}
def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="Rust extraAgents iterator projection using Chrono 0.4.38",
                            boundary_basis="Full #115 FDE, extraAgents reader call, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))

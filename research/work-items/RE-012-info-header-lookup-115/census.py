"""RE-012 #3921. Resolve the #115 raw header lookup and its two http Locations."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prev = runpy.run_path(str(HERE.parent / "RE-012-info-raw-content-type-115/census.py"))
prior, base, q, relocs, resolve = (prev[k] for k in ("prior", "base", "q", "relocs", "resolve"))
sha, require = q["sha"], q["require"]
RAW, GET, FIND = prev["RAW"], prev["GET"], prev["FIND"]
WINDOW_PREFIX = "node115-info-header-lookup-"
ROOTS = {GET: "Raw response header lookup, visible ASCII and tab check, owned string"}
HASH, WRITE = 0x2EDD070, 0x2ED9100
SINK = ("Hasher5write", 4, WRITE)
LUT = ("rodata", 2, 0x641E40)
PLAN = {GET: prev["PLAN"][GET], FIND: prev["PLAN"][FIND],
        HASH: (957, "hash_elem_using", [("LCPI", 2, 0x4522F0), ("LCPI", 2, 0x4511C0),
                                       SINK, SINK, LUT, SINK, LUT, LUT]),
        WRITE: (471, "Hasher5write", [])}


def incoming(node):
    elf = ELFFile(io.BytesIO(node.data))
    text = elf.get_section_by_name(".text")
    code, start = text.data(), text["sh_addr"]
    hits = []
    # Check even unaligned E8/E9 candidates. LEA with mod=00, r/m=101
    # ends with the same four-byte RIP displacement.
    for op in (b"\xe8", b"\xe9", b"\x8d"):
        p = -1
        while (p := code.find(op, p+1)) >= 0 and p+5 <= len(code):
            if op == b"\x8d" and (p+6 > len(code) or code[p+1] & 0xc7 != 5):
                continue
            end = p + (6 if op == b"\x8d" else 5)
            if start + end + struct.unpack_from("<i", code, end-4)[0] == GET:
                hits.append(start+p)
    require(hits == [0x2ED9302], "incoming candidates")
    dyn = elf.get_section_by_name(".rela.dyn").data()
    require(not any(k == 8 and v == GET for _, k, v in struct.iter_unpack("<QQq", dyn)), "relative pointer")
    ins = {i.address: i for i in node.instructions(RAW)}
    key, size, call = (ins[a] for a in (0x2ED92F3, 0x2ED92FD, hits[0]))
    require(key.mnemonic == "lea" and key.address+key.size+key.disp == 0x641E34
            and size.op_str == "ecx, 0xc" and call.mnemonic == "call" and call.op_str == hex(GET)
            and node.read(0x641E34, 12, ".rodata") == b"content-type", "header selector")
    print("direct/LEA candidates", list(map(hex, hits)), "relative pointers 0")
    return dict(start=hex(start), size=len(code), hits=list(map(hex, hits)), relas=len(dyn)//24,
                selector=node.read(key.address, call.address+call.size-key.address, ".text").hex(),
                route=prev["bindings"](node))


def frame(node, e, sec, va):
    f = node.frame(va)
    raw = e.get_section_by_name(".eh_frame").data()
    offset, = [o for o, k, sym, a, _ in relocs(e, ".eh_frame") if (k, sym, a) == (2, sec.name, 0)]
    cie = offset-4-struct.unpack_from("<I", raw, offset-4)[0]
    header = raw[cie:cie+24]
    require(header[:4] == struct.pack("<I", 20) and header == node.read(f["cie"], 24, ".eh_frame")
            and f["lsda"] is None, "CIE")
    start = offset-8
    src = raw[start:start+4+struct.unpack_from("<I", raw, start)[0]]
    require(src[8:12] == bytes(4), "PC32")
    out = bytearray(src)
    struct.pack_into("<Ii", out, 4, f["fde"]+4-f["cie"], va-f["fde"]-8)
    require(out == node.read(f["fde"], len(out), ".eh_frame"), "placed FDE")
    return dict(cie=header.hex(), source=src.hex(), placed=out.hex())


def data(node, obj, e, ref, va):
    symbol = ref[4]
    if isinstance(symbol["st_shndx"], int):
        sec = e.get_section(symbol["st_shndx"])
        pos = symbol["st_value"]
    else:
        e, sec = resolve(obj, ref[2], e)
        pos = 0
    if va not in (0x6460FB8, 0x64615B0):
        size = {0x642EDF: 256, 0x641E40: 256, 0x4522F0: 16, 0x4511C0: 16, 0x641E34: 12}[va]
        buf = sec.data()[pos:pos+size]
        require(buf == node.read(va, size, ".rodata"), "constant " + hex(va))
        return dict(raw=buf.hex())
    buf = sec.data()[pos:pos+24]
    off, kind, _, add, sym = next(relocs(e, sec.name))
    require((off, kind) == (pos, 1) and buf == node.read(va, 24, ".data.rel.ro"), "Location")
    _, n, line, col = struct.unpack("<QQII", buf)
    i = sym["st_value"]+add
    path = e.get_section(sym["st_shndx"]).data()[i:i+n]
    require(path == node.read(0x43C9BE, n, ".rodata") and path.endswith(b"http-0.2.12/src/header/map.rs"),
            "filename")
    print(hex(va), "Location", n, line, col)
    return dict(raw=buf.hex(), path_sha256=sha(path), path_va="0x43c9be", line=line, column=col)


def census(build):
    node = q["Image"](q["NODE"])
    edges = incoming(node)
    obj = prior["objects"](build / "rows")
    e, caller = resolve(obj, "raw_response")
    require(caller.data() == (prev["HERE"] / "bodies.bin").read_bytes(), "caller")
    key, edge = list(relocs(e, caller.name))[:2]
    require(key[:2] == (22, 2) and key[3] == -4 and edge[:2] == (35, 4) and edge[3] == -4, "selector")
    pools = {hex(0x641E34): data(node, obj, e, key, 0x641E34)}
    chain = {GET: (edge[2], *resolve(obj, edge[2], e))}
    helpers = []
    for va, plan in PLAN.items():
        name, elf, sec = chain[va]
        require(plan[1] in name, "symbol")
        if va == WRITE:
            require(elf.get_section_by_name(".rela"+sec.name) is None
                    and sec.data() == node.code(va) and len(sec.data()) == plan[0], "raw leaf")
            item = dict(start=hex(va), section=sec.name, raw=sec.data().hex(), fde=node.frame(va),
                        raw_equal=plan[0], fields=[])
            print(hex(va), plan[0], "raw equal")
        else:
            item = base["compare"](node, elf, sec, va, plan)
        item["frame_bytes"] = frame(node, elf, sec, va)
        for ref, field in zip(relocs(elf, sec.name) if plan[2] else [], item["fields"], strict=True):
            dest = int(field["dest"], 16)
            if dest in PLAN:
                found = ref[2], *resolve(obj, ref[2], elf)
                require(chain.setdefault(dest, found) == found, "distinct helper")
            if ref[1] == 2:
                result = data(node, obj, elf, ref, dest)
                require(pools.setdefault(hex(dest), result) == result, "constant drift")
        item.update(symbol=name)
        if va != GET:
            helpers.append(item)
            continue
        row, body = item, sec.data()
        mask = {r["offset"]+i for r in row["fields"] for i in range(4)}
        spans = [a for a, fs in node.frames.items() if len(fs) == 1 and fs[0]["end"]-a == len(body)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                           enumerate(zip(node.code(a), body, strict=True)))]
        require(matches == [va], "twin")
        for i in range(len(body)):
            changed = bytearray(body)
            changed[i] ^= 1
            require(base["place"](va, changed, row["fields"]) != node.code(va) or i in mask, "opcode")
        row.update(start=GET, end=GET+len(body), label=ROOTS[GET], source_offset=0,
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   matches=list(map(hex, matches)), examined=len(spans))
        print("single-start FDEs", len(matches), "/", len(spans), "nonfield flips", len(body)-len(mask))
    alt = prior["objects"](build / "trim")
    alt_name, = [k for k in alt if "rows6header" in k]
    e, sec = resolve(alt, alt_name)
    require(len(sec.data()) == 264, "trim control")
    print("trimming rejected", len(sec.data()), "vs", len(body))
    deps = HERE.parent / "RE-002-node115-dep-vendored-crates-axum-core-proof"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "build.sh",
             HERE.parent / "RE-012-info-raw-tuple-115/rows.rs", HERE.parent / "RE-012-info-margin-rows-115/top.rs",
             prev["HERE"] / "bodies.bin", prev["HERE"] / "census.py", Path(prior["__file__"]), Path(base["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=[row], incoming=edges, pools=pools, uncredited=helpers,
               trim=dict(raw=sec.data().hex(), fields=[r[:4] for r in relocs(e, sec.name)]),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), body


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
                            source_kind="Independent Rust header lookup",
                            boundary_basis="Full #115 FDE, raw response caller, rustc 1.95.0 symbol, complete CIE and FDE",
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

"""RE-012 #3921. Static ELF comparison for the #115 raw response."""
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
RAW, GET, FIND, DROP, NEXT = 0x2ED92E0, 0x2EF4190, 0x2F04A70, 0x2ED9590, 0x2EF3930
WINDOW_PREFIX = "node115-info-raw-content-type-"
ROOTS = {RAW: "Raw reply status and bytes with content-type or application/json"}
PANIC = ("panic_in_cleanup", 9, 0x64DF4C0)
BOUNDS = ("panic_bounds_check", 9, 0x64DF620)
HEADER = ("rows6header", 4, GET)
CLEAN = ("drop_in_place$LT$http..header..map..HeaderMap", 4, DROP)
NAME = ("HdrName10from_bytes", 4, FIND)
TABLE = ("anon.", 2, 0x642EDF)
PLAN = {
    RAW: (277, "raw_response", [
        ("anon.", 2, 0x641E34), HEADER, ALLOC, ("anon.", 2, 0x453040),
        ("anon.", 2, 0x458860), ("anon.", 2, 0x458860),
        ("rows7respond", 4, NEXT), CLEAN, ERROR, CLEAN, RESUME, PANIC]),
    GET: (255, HEADER[0], [NAME, ERROR, ("anon.", 2, 0x6460FB8), BOUNDS, ALLOC, COPY, ERROR]),
    FIND: (903, NAME[0], [TABLE, ("parse_hdr", 9, 0x64E2548), ("hash_elem_using", 4, 0x2EDD070),
                         ("bcmp", 9, 0x64DF9F8), TABLE, ("anon.", 2, 0x64615B0), BOUNDS]),
    DROP: (318, CLEAN[0], [FREE, ("4drop17", 4, 0x2EEA900), FREE, FREE, FREE,
                           ("ExtraValue", 4, 0x2ED94C0), PANIC, FREE, RESUME, PANIC]),
}


def bindings(node):
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data())}
    slots = {0x64E77E0: RAW, 0x64DF4C0: 0x1680CAB, 0x64DF620: 0x1680CBF,
             0x64E2548: 0x2E54310, 0x6460FB8: 0x43C9BE, 0x64615B0: 0x43C9BE}
    require(all(rel[a] == (8, v) for a, v in slots.items()), "ELF relative bindings")
    k, v = rel[0x64DF9F8]
    require((k & 0xffffffff, v) == (6, 0) and
            elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name == "bcmp", "bcmp import")
    caller = 0x2B92590
    call, = [i for i in node.instructions(caller) if i.address == 0x2B925E1]
    require(call.mnemonic == "call" and "[rip" in call.op_str and
            call.address + call.size + call.disp == 0x64E77E0, "raw reply edge")
    return dict(caller=node.frame(caller), site=hex(call.address), raw=call.bytes.hex(),
                relative={hex(a): hex(v) for a, v in slots.items()}, common=base["bindings"](node))


def pool(node, obj, elf, r, dest):
    _, _, name, _, sym = r
    if isinstance(sym["st_shndx"], int):
        sec = elf.get_section(sym["st_shndx"])
        require(sym["st_value"] == 0, "pool offset")
    else:
        elf, sec = resolve(obj, name)
    data = sec.data()
    if dest in (0x6460FB8, 0x64615B0):
        target = node.read(dest, 24, ".data.rel.ro")
        require(len(data) == 24 and data[16:] == target[16:], "panic line and column")
        off, kind, _, add, path = next(iter(relocs(elf, sec.name)))
        require((off, kind, add, path["st_value"]) == (0, 1, 0, 0), "path reference")
        src = elf.get_section(path["st_shndx"]).data()[:int.from_bytes(data[8:16], "little")]
        dst = node.read(0x43C9BE, int.from_bytes(target[8:16], "little"), ".rodata")
        require(src == b"vendor/http-0.2.12/src/header/map.rs" and dst.endswith(src), "path suffix")
        return dict(source=data.hex(), target=target.hex(), suffix=src.decode(), target_path_sha256=sha(dst))
    sizes = {0x641E34: 12, 0x453040: 16, 0x458860: 32, 0x642EDF: 256}
    require(len(data) == sizes[dest] and data == node.read(dest, len(data), ".rodata"), "pool bytes")
    return dict(raw=data.hex())


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    funcs = {RAW: ("raw_response", *resolve(obj, "raw_response"))}
    pools, helpers = {}, []
    for va, (size, key, plan) in PLAN.items():
        name, elf, sec = funcs[va]
        raw, target = sec.data(), node.code(va)
        require(key in name and len(raw) == len(target) == size, "complete symbol and FDE")
        fields = []
        for r, (fragment, kind, dest) in zip(relocs(elf, sec.name), plan, strict=True):
            off, k, symbol, add, _ = r
            require(k == kind and fragment in symbol and raw[off:off+4] == bytes(4), "RELA")
            require(add == (12 if (va, off) == (RAW, 148) else -4), "addend")
            fields.append(dict(offset=off, kind=k, symbol=symbol, addend=add, dest=hex(dest)))
            if k == 2:
                data = pool(node, obj, elf, r, dest)
                require(pools.setdefault(hex(dest), data) == data, "shared pool")
            if dest in PLAN or dest == NEXT:
                link = symbol, *resolve(obj, symbol, elf)
                require(funcs.setdefault(dest, link) == link, "same callee")
        place = base["place"]
        placed = place(va, raw, fields)
        require(placed == target, "placement")
        for i, field in enumerate(fields):
            bad = fields.copy()
            bad[i] = dict(field, dest=hex(int(field["dest"], 16) + 1))
            require(place(va, raw, bad) != target, "off-by-one destination")
        require(place(va, bytes([raw[0] ^ 1]) + raw[1:], fields) != target, "opcode")
        mask = {r["offset"] + j for r in fields for j in range(4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == size]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                          enumerate(zip(node.code(a), raw, strict=True)))]
        require(va in matches and (va not in (RAW, GET) or matches == [va]), "candidate scan")
        count = sum(x == y for x, y in zip(raw, target))
        print(hex(va), count, "/", size, "raw,", len(fields), "fields, placed equal,",
              len(matches), "/", len(spans), "same-size matches")
        item = dict(start=va, end=va+size, fde=node.frame(va), raw=raw.hex(), target=target.hex(),
                    raw_equal=count, placed_equal=size, source_body_sha256=sha(raw), target_sha256=sha(target),
                    relocations=fields, symbol=name, examined=len(spans), matches=list(map(hex, matches)),
                    unwind=base["unwind"](node, elf, sec, va))
        if va == RAW:
            row, blob = dict(item, label=ROOTS[RAW], source_offset=0), raw
        else:
            helpers.append(item)
    alt = prior["objects"](build / "changed")
    e, s = resolve(alt, "raw_response")
    require(s.data() == blob, "literal control changed code")
    ref, = [r for r in relocs(e, s.name) if r[0] == 80]
    bad_data = e.get_section(ref[4]["st_shndx"]).data()
    require(bad_data == b"application/jsom" and bytes.fromhex(pools["0x453040"]["raw"]) ==
            b"application/json", "literal control")
    name, e, s = funcs[NEXT]
    require(len(s.data()) == 2169 and len(node.code(NEXT)) == 1487, "downstream gap")
    gap = dict(symbol=name, raw=s.data().hex(), fde=node.frame(NEXT), target=node.code(NEXT).hex(),
               fields=[r[:4] for r in relocs(e, s.name)])
    print("same-code literal control rejected, downstream", hex(NEXT), "2169 vs 1487")
    batch = HERE.parent / "RE-015-node115-info-api-identity-batch-10/harness"
    files = [batch / "Cargo.lock", batch / "Cargo.toml", batch / "myinner/src/lib.rs",
             batch / "vendor/http-0.2.12/src/header/map.rs", batch / "vendor/http-0.2.12/src/header/value.rs",
             HERE / "rows.rs", HERE / "build.sh", HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=[row], helpers=helpers, pools=pools, incoming=bindings(node),
               changed_literal=bad_data.hex(), unmatched=gap,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), blob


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
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, raw response slot and literal bindings, rustc 1.95.0 symbol, CFI and LSDA",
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

"""RE-012 #3921. Open-order child lookup, recursive edges and Vec collection."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPOT = HERE.parent / "RE-006-i3915-children"
PERP = HERE.parent / "RE-006-i3915-perp-children"
# Reuse the MIT orderbook ELF extractor in a private module with #115 API VAs.
spec = importlib.util.spec_from_file_location("child_elf", SPOT / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
base = runpy.run_path(str(HERE.parent / "RE-012-info-annotation-collector-115/compare.py"))
q = base["q"]
require, sha = q["require"], q["sha"]
WINDOW_PREFIX = "node115-info-child-orders-"
MARKETS = {
    "perp": (0x234E5F0, 0x2427800, 955, [(0x23DB9B0, 0x23DBC53), (0x23DE9F0, 0x23DED4F)]),
    "spot": (0x236A2E0, 0x2427470, 897, [(0x23DBE90, 0x23DC1FF), (0x23DE360, 0x23DE78F)]),
}
HELPERS = {
    0x24C6EA0: v.SPECS[0x57F7BD0],
    0x24C68E0: v.SPECS[0x57FBF50],
    0x26F5C10: ("get_index_of", 244, v.SPECS[0x4EF4010][2]),
    0x230AF10: v.SPECS[0x5B1E430],
    0x23107F0: v.SPECS[0x5B24900],
    0x231E050: ("do_reserve_and_handle", 142, "error grow error"),
}
DIRECT = {
    "users": ("binary_search_by", 0x24C6EA0), "orders": ("binary_search_by", 0x24C68E0),
    "index": ("get_index_of", 0x26F5C10), "row": ("drop_in_place$LT$state..Row", 0x230AF10),
    "vector": ("drop_in_place$LT$alloc..vec..Vec$LT$state..Row", 0x23107F0),
    "reserve": ("do_reserve_and_handle", 0x231E050), "grow": ("finish_grow", 0x231DC90),
    "resume": ("_Unwind_Resume", 0x63F0A50), "trigger": ("7trigger17", 0x23DE9F0),
    "trailing": ("8trailing17", 0x23DDD90), "secondary": ("9secondary17", 0x23E02C0),
}
SLOTS = dict(alloc=0x64DF480, free=0x64DF4A0, error=0x64DF498, bounds=0x64DF620,
             overflow=0x64DF520, abort=0x64DF4C0, memcpy=0x64DF508, memcmp=0x64DFB50)


def data(node):
    elf = ELFFile(io.BytesIO(node.data))
    rel = elf.get_section_by_name(".rela.dyn")
    syms = elf.get_section(rel["sh_link"])
    refs = {a: (k, add) for a, k, add in struct.iter_unpack("<QQq", rel.data())}
    for name, slot in SLOTS.items():
        k, add = refs[slot]
        if name in v.SLOTS:
            require((k, add) == (8, v.SLOTS[name][1]), name)
            node.frame(add)
        else:
            require(k & 0xffffffff == 6 and add == 0 and syms.get_symbol(k >> 32).name == name, name)
    require(refs[0x64EFA28] == (8, 0x5CAD7B0), "personality slot")
    locations = {}
    for addr in (0x644AC08, 0x64379F0, 0x6437A08, 0x6437880, 0x64379D8):
        kind, path = refs[addr]
        length, line, column = struct.unpack("<QII", node.read(addr+8, 16, ".data.rel.ro"))
        require(kind == 8, "Location pointer")
        locations[node.read(path, length, ".rodata").decode(), line, column] = addr
    require(len(locations) == 5, "Locations")
    return locations, dict(slots={k: refs[a] for k, a in SLOTS.items()}, common=base["bindings"](node))


def place(addr, raw, rows, bindings):
    linked = bytearray(raw)
    for r, (_, kind, dest) in zip(rows, bindings, strict=True):
        off = r["offset"]
        require((r["kind"], r["addend"], r["width"]) == (kind, -4, 4)
                and linked[off:off+4] == bytes(4), "relocation")
        struct.pack_into("<i", linked, off, dest-4-(addr+off))
    return bytes(linked)


def check_body(node, addr, item, bindings, root):
    symbol, raw, rows, cie, frame, lsda = item
    entry = node.frame(addr)
    target = node.code(addr)
    require(len(raw) == len(target) == v.u32(frame, 12), "complete extent")
    operands = {}
    for ins in node.instructions(addr):
        if ins.mnemonic in ("call", "jmp") and ins.imm_size == 4:
            operands[ins.address-addr+ins.imm_offset] = ins.operands[0].imm
        if "rip" in ins.op_str and ins.disp_size == 4:
            operands[ins.address-addr+ins.disp_offset] = ins.address+ins.size+ins.disp
    require(all(operands.get(r["offset"]) == dest for r, (_, _, dest)
                in zip(rows, bindings, strict=True)), "instruction operands")
    placed = place(addr, raw, rows, bindings)
    require(placed == target, f"placement {addr:#x}")
    stats = v.byte_progress.compare(raw, target, rows)
    require(stats["relocation_qualified"], "residual mismatch")
    head, fde = v.linked_frame(cie, frame, entry, 0x64EFA28)
    start = entry["fde"]
    linked = node.read(start, 4+v.u32(node.read(start, 4, ".eh_frame"), 0), ".eh_frame")
    pad = 4 if addr == 0x26F5C10 else 0
    require(fde[4:] == linked[4:]+bytes(pad) and len(fde) == len(linked)+pad and
            head == node.read(entry["cie"], len(head), ".eh_frame"), f"frame {addr:#x}")
    require(bool(lsda) == bool(entry["lsda"]) and
            (not lsda or lsda == node.read(entry["lsda"], len(lsda), ".gcc_except_table")), "LSDA")
    print(hex(addr), "raw", stats["raw_equal_bytes"], "/", len(raw), "fields", len(rows),
          "FDE", len(linked), "LSDA", len(lsda))
    out = dict(start=addr, end=entry["end"], frame=entry, cie=head.hex(), object_fde=frame.hex(),
               placed_fde=fde.hex(), target_fde=linked.hex(), lsda=lsda.hex(), symbol=v.stable(symbol),
               raw=raw.hex(), source_body_sha256=sha(raw), target_sha256=sha(target), stats=stats,
               relocations=[dict(r, symbol=v.stable(r["symbol"]), role=role, dest=dest)
                            for r, (role, _, dest) in zip(rows, bindings, strict=True)])
    if not root:
        return out
    if lsda:
        sites = node.sites(addr)[0]
        require(len(sites) == 8 and [base["landing"](sites, off) for off in (0x108, 0x138, 0x1c3)]
                == [(498, 0), (459, 0), (480, 0)], "collector unwind")
        out["sites"] = sites
    mask = {r["offset"]+i for r in rows for i in range(4)}
    candidates = sorted(a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"]-a == len(raw))
    masked = [a for a in candidates if all(i in mask or x == y for i, (x, y)
                                           in enumerate(zip(raw, node.code(a), strict=True)))]
    hits = [a for a in masked if place(a, raw, rows, bindings) == node.code(a)]
    require(hits == [addr], "placed candidates")
    for i in set(range(len(raw)))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(place(addr, bad, rows, bindings) != target, "byte corruption")
    for i, (role, kind, dest) in enumerate(bindings):
        bad = bindings.copy()
        bad[i] = role, kind, dest+1
        require(place(addr, raw, rows, bad) != target, "destination shift")
        if role == "callback":
            bad[i] = role, kind, (0x2427470 if dest == 0x2427800 else 0x2427800)
            require(place(addr, raw, rows, bad) != target, "wrong market")
    out.update(candidates=candidates, masked=masked, placed_matches=hits,
               mutations=len(raw)-len(mask), instructions=len(node.instructions(addr)))
    print("masked", [hex(a) for a in masked], "of", len(candidates), "placed", hex(addr))
    return out


# Adapted from MIT RE-006-i3915-children. Reserve is in the cold
# text section in this build.
def extract(tmp, specs):
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(tmp.glob('release/deps/state-*.rcgu.o'))
               if '.state.' in p.name or '.hl_i3908_b11_one-' in p.name]
    found = {}
    for o in objects:
        syms = o.get_section_by_name('.symtab')
        for s in syms.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC':
                continue
            for a, (frag, n, _) in specs.items():
                if frag not in s.name or s['st_size'] != n:
                    continue
                idx = s['st_shndx']
                sec = o.get_section(idx)
                prefix = '.text.unlikely.' if a == 0x231E050 else '.text.'
                require(a not in found and s['st_value'] == 0 and sec.data_size == n
                        and sec.name == prefix + s.name, 'symbol extent '+hex(a))
                rel = o.get_section_by_name('.rela'+sec.name)
                rows = []
                if rel:
                    require(rel['sh_info'] == idx, 'RELA target')
                    for r in rel.iter_relocations():
                        z = syms.get_symbol(r['r_info_sym'])
                        k = r['r_info_type']
                        loc = v.source_location(objects, o, z) if k == 2 else None
                        rows.append(dict(offset=r['r_offset'], kind=k, width=4, addend=r['r_addend'],
                                         symbol=z.name, location=loc))
                found[a] = (s.name, sec.data(), rows, *v.frame_parts(o, idx))
    require(set(found) == set(specs), 'incomplete build')
    return found


def gaps(folder, specs):
    out = {}
    for file in sorted(folder.glob("release/deps/state-*.state.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC":
                continue
            for tag, size in specs.items():
                if tag in sym.name and size == sym["st_size"]:
                    raw = elf.get_section(sym["st_shndx"]).data()
                    require(tag not in out and len(raw) == size, "gap extent")
                    out[tag] = dict(size=size, raw=raw.hex())
    require(out.keys() == specs.keys(), str(folder) + str(out.keys()))
    return out


def market(node, name, build, locations):
    collect, lookup, size, sources = MARKETS[name]
    roles = ("trigger trailing memcpy regular" if name == "perp" else "secondary regular memcpy")
    specs = {
        collect: ("SpecFromIterNested", 523,
                  "callback alloc memcpy callback reserve memcpy error row abort row vector resume abort"),
        lookup: ("8call_mut17h", size, "memcmp users orders index "+roles+" location bounds"),
        **HELPERS,
    }
    direct = dict(DIRECT, callback=("8call_mut17h", lookup), regular=("7regular17", sources[0][0]))
    objects = extract(build/"collect", {collect: specs[collect]})
    objects.update(extract(build/"lookup", {lookup: specs[lookup], **HELPERS}))
    records, helpers = [], []
    for a, (_, _, names) in specs.items():
        bindings = []
        for r, role in zip(objects[a][2], names.split(), strict=True):
            if role == "location":
                bindings.append((role, 2, locations[r["location"]]))
                continue
            if role in direct:
                frag, dest = direct[role]
                kind = 4
                if role != "resume":
                    node.frame(dest)
                if role in ("users", "orders", "index") or role == "row" and a != collect:
                    require(r["symbol"] == objects[dest][0], role)
            else:
                frag = v.SLOTS[role][0] if role in v.SLOTS else role
                dest, kind = SLOTS[role], 9
            require(frag in r["symbol"], role)
            bindings.append((role, kind, dest))
        root = a in (collect, lookup)
        row = check_body(node, a, objects[a], bindings, root)
        (records if root else helpers).append(row)
    refs = objects[collect][2]
    require(refs[0]["symbol"] == refs[3]["symbol"] and refs[7]["symbol"] == refs[9]["symbol"],
            "callback and row references")
    sites = [(caller, site, collect) for caller, site in sources]
    sites.extend((collect, collect+i, lookup) for i in (0x56, 0x108))
    if name == "spot":
        sites.extend([(0x23E02C0, 0x23E02F0, 0x23DE360), (0x2362850, 0x236290B, 0x23E02C0),
                      (0x2362850, 0x236299B, 0x23DBE90)])
    else:
        sites.extend([(0x2367170, 0x236723B, 0x23DE9F0), (0x2367170, 0x23672FB, 0x23DB9B0)])
    edges = []
    for caller, site, dest in sites:
        ins, = [i for i in node.instructions(caller) if i.address == site]
        require(ins.mnemonic == "call" and ins.op_str == hex(dest), hex(site))
        edges.append(dict(caller=caller, site=site, dest=dest, raw=ins.bytes.hex()))
    controls = {
        "alone": gaps(build/"alone", {"SpecFromIterNested": 507}),
        "lookup": gaps(build/"lookup", {"SpecFromIterNested": 725, "finish_grow": 380}),
        "collect": gaps(build/"collect", {"8call_mut17h": 1509 if name == "perp" else 1449,
                                         "do_reserve_and_handle": 127, "drop_in_place$LT$state..Row": 125,
                                         "drop_in_place$LT$alloc..vec..Vec$LT$state..Row": 98}),
    }
    return records, dict(edges=edges, helpers=helpers, gaps=controls)


def census(build):
    node = q["Image"](q["NODE"])
    locations, links = data(node)
    records, detail, bodies = [], {}, bytearray()
    for name in MARKETS:
        pair, detail[name] = market(node, name, build/name, locations)
        for row in pair:
            raw = bytes.fromhex(row["raw"])
            if row["start"] == 0x236A2E0:
                require(raw == bodies[:523], "collector twin")
                row["source_offset"] = 0
            else:
                row["source_offset"] = len(bodies)
                bodies.extend(raw)
            records.append(row)
    paths = [HERE/"build.sh", SPOT/"verify.py", Path(base["__file__"]), Path(q["__file__"]),
             ROOT/"src/node115-base/src/l1_map.rs",
             HERE.parent/"RE-004-i3908-b11-spendable-freeze-and-collect/harness/one/src/lib.rs"]
    paths += [p/f for p in (SPOT, PERP) for f in ("Cargo.toml", "Cargo.lock", "state.rs")]
    doc = dict(target_sha256=q["SHA"], records=records, markets=detail, bindings=links,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths})
    return (json.dumps(doc, indent=2)+"\n").encode(), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    roots = [(a, name, i == 0) for name, spec in MARKETS.items() for i, a in enumerate(spec[:2])]
    for index, ((a, name, collect), row) in enumerate(zip(roots, records, strict=True)):
        require(row["start"] == a and row["placed_matches"] == [a], "registration")
        label = "Vec collection of resolved child rows" if collect else "child lookup by user and ID with slab fallback"
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="orderbook", target="node115",
                            dependency="rust-alloc" if collect else None, label=f"Shared order rendering {name} {label}",
                            start=a, end=row["end"], target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="Rust 1.95.0 Vec specialization" if collect else "Independent Rust query callback",
                            boundary_basis="Complete #115 FDE, STT_FUNC, caller, RELA placement and unwind records",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", index, "relocations"])))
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

"""RE-007 #3916. Static SettledOutcomeHistory cleanup, node #115."""
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-007-risk-spot-clearinghouse-drop")
drop = runpy.run_path(str(BASE / "verify.py"))
v, elf, need, name = (drop[key] for key in ("v", "elf", "need", "name"))
VA = 0x18796c0
GOT = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
LOC = {0x64459b0: (2489, 9), 0x6445938: (169, 43)}


def build(root):
    units = {}
    for path in sorted(root.glob("probe.probe.*rcgu.o")):
        for sym, (code, rel) in elf.functions(path.read_bytes()).items():
            units.setdefault(sym, []).append((code, rel, path))
    sym, = [k for k in units if "drop_in_place$LT$state..oracle_hip3..SettledOutcomeHistory$GT$" in k]
    unit, = units[sym]
    children = {}
    for r in unit[1]:
        key = name(r)
        if key in units:
            candidates = units[key]
            local = [u for u in candidates if u[2] == unit[2]] or candidates
            need(all(u[:2] == local[0][:2] for u in local), "ambiguous definition")
            children[key] = local[0][:2]
    return sym, unit, children


def place(body, rows, va, targets):
    linked, bound = bytearray(body), {}
    for r, dest in zip(rows, targets, strict=True):
        field = r["offset"]
        kind = 9 if dest in GOT else 2 if dest in LOC else 4
        need((r["kind"], r["addend"], r["width"], body[field:field+4]) ==
             (kind, -4, 4, bytes(4)), "field")
        need(bound.setdefault(name(r), dest) == dest, "binding")
        struct.pack_into("<i", linked, field, dest + r["addend"] - va - field)
    need(len(bound) == len(set(bound.values())) == 12, "alias")
    return bytes(linked), bound


def nested(root, key):
    copies = []
    for path in root.glob("probe.probe.*rcgu.o"):
        fs = elf.functions(path.read_bytes())
        if key in fs:
            copies.append(fs[key])
    need(copies and all(c == copies[0] for c in copies), "nested copies")
    return copies[0]


def check_nested(t, md, root, references):
    for addr, key in references.items():
        code, fields = nested(root / "first", key)
        need((code, fields) == nested(root / "second", key), "nested repeat")
        raw = t.read(addr, t.fde_extent(addr))
        delta = elf.bp.compare(code, raw, elf.strip(fields))["non_relocation_difference_offsets"]
        print("nested", hex(addr), len(code), elf.sha(code), elf.sha(raw), delta)
        if addr == 0x2304c50:
            need(not delta and list(v["destinations"](md, raw, addr)) ==
                 [0x64df4a0, 0x64df4a0, 0x24722c0], "bucket cleanup")
        else:
            need(addr == 0x24722c0 and len(delta) == 14, "tree residual")
            for start in (67, 428):
                for b in (raw, code):
                    print(hex(start), b[start:start+8].hex(),
                          [(i.mnemonic, i.op_str) for i in md.disasm(b[start:start+8], start)])


def main(root, write):
    t, node = elf.Target(), v["uw"].load_target()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    for start, end, sites in [(0x18a7e30, 0x18a84f2, [0x18a8328, 0x18a84df]),
                              (0x197a6c0, 0x197ea63, [0x197c6a4, 0x197e8c9])]:
        need(start + t.fde_extent(start) == end, "caller extent")
        hits = [i.address for i in md.disasm(t.read(start, end-start), start)
                if i.mnemonic in ("jmp", "call") and i.op_str == hex(VA)]
        need(hits == sites, "caller")
        for site in hits:
            print("xref", hex(start), hex(site), t.read(site-23, 28).hex())
    sym, (body, rows, path), children = build(root / "first")
    other, (b, r, repeat), again = build(root / "second")
    need((sym, body, rows, children) == (other, b, r, again), "repeat")
    for variant, size, count in [("three", 622, 28), ("sixteen", 755, 33)]:
        _, (control, fields, _), _ = build(root / variant)
        need((len(control), len(fields)) == (size, count), "unit control")
        print("control", variant, size, count, elf.sha(control))
    raw = t.read(VA, t.fde_extent(VA))
    dest = list(v["destinations"](md, raw, VA))
    linked, bound = place(body, rows, VA, dest)
    stats = elf.bp.compare(body, raw, elf.strip(rows))
    need(linked == raw and stats["relocation_qualified"], "placement")
    print(hex(VA), len(raw), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], Counter(r["kind"] for r in rows))
    print("source", body.hex())
    print("target", raw.hex())
    obj, dst = v["frame"](path, sym), node.frame(VA)
    need(obj == v["frame"](repeat, sym), "repeat frame")
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]), len(dst["sites"]), "sites")
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(obj[key] == dst[key], key)
        print(key, obj[key].hex() if isinstance(obj[key], bytes) else obj[key])
    for packet, caller in [(BASE, 0x18a7e30), (drop["PARENT"], 0x197a6c0)]:
        rel = json.loads((packet / "records.json").read_bytes())[hex(caller)]["relocations"]
        references = [x["offset"] for x in rel if int(x["resolved"], 16) == VA]
        need(len(references) == 2 and all("SettledOutcomeHistory" in x["symbol"]
             for x in rel if x["offset"] in references), "caller role")
        print("caller fields", hex(caller), *map(hex, references))
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, target in GOT.items():
        need(slot in dest and ptr[slot] == target, "slot")
        print("RELATIVE", hex(slot), hex(target))
    with elf.TARGET.open("rb") as fd:
        target = ELFFile(fd)
        rel, = [r for r in target.get_section_by_name(".rela.plt").iter_relocations()
                if r["r_offset"] == 0x64ee178]
        need(rel["r_info_type"] == 7 and bound["_Unwind_Resume"] == 0x63f0a50 and
             target.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name ==
             "_Unwind_Resume", "import")
    keys = {k for k, addr in bound.items() if addr in LOC}
    coords = drop["locations"](root / "first", keys)
    need(coords == drop["locations"](root / "second", keys), "repeat locations")
    for k in sorted(keys, key=bound.get):
        addr = bound[k]
        need(coords[k] == LOC[addr] and dest.count(addr) == 3 and ptr[addr] == 0x43b901
             and elf.rodata(t, addr, 24) == struct.pack("<QQII", 0, 69, *coords[k])
             and elf.rodata(t, ptr[addr], 69).endswith(b"hashbrown-0.15.2/src/raw/mod.rs"), "path")
        print("location", hex(addr), coords[k], "path lengths", 75, 69)
    need({bound[k] for k in children} ==
         {0x23248a0, 0x23257d0, 0x18943d0, 0x1893e40, 0x187ec50, 0x1890b10}, "helpers")
    references = {}
    shared = 0
    for k, (code, fields) in children.items():
        addr = bound[k]
        actual = t.read(addr, t.fde_extent(addr))
        result = elf.bp.compare(code, actual, elf.strip(fields))
        print("helper", hex(addr), len(code), len(actual), elf.sha(code), elf.sha(actual),
              result["non_relocation_difference_offsets"])
        need(result["relocation_qualified"], "helper text")
        reached = list(v["destinations"](md, actual, addr))
        rebuilt = bytearray(code)
        for f, edge in zip(fields, reached, strict=True):
            offset = f["offset"]
            kind = 9 if edge in GOT else 2 if edge in LOC else 4
            need((f["width"], f["kind"], f["addend"], code[offset:offset+4]) ==
                 (4, kind, -4, bytes(4)), "helper RELA")
            if name(f) in bound:
                need(edge == bound[name(f)], "shared edge")
                shared += 1
            else:
                references[edge] = name(f)
                need(addr == 0x23257d0 and (offset, edge) in
                     ((0x2c, 0x24722c0), (0x7d, 0x2304c50)), "nested target")
            struct.pack_into("<i", rebuilt, offset, edge-4-addr-offset)
        need(rebuilt == actual, "helper placement")
        print("helper targets", hex(addr), *map(hex, reached))
    need(shared == 28, "shared count")
    print("shared", shared)
    need(set(references) == {0x24722c0, 0x2304c50}, "nested targets")
    check_nested(t, md, root, references)
    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] ^= 1
        try:
            damaged = place(changed, rows, VA, dest)[0]
        except ValueError:
            need(any(r["offset"] <= i < r["offset"]+4 for r in rows), "mutation")
        else:
            need(damaged != raw, "mutation")
    for shift in (-1, 1):
        need(t.read(VA+shift, len(body)) != linked, "boundary")
    drop["corrupt"](body, rows, dest, raw, VA, place)
    row = dict(start=VA, end=VA+len(body), target="node115", sha256=elf.TARGET_SHA256,
               symbol=sym, relocations=elf.resolve([dict(r) for r in rows], raw, VA),
               source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw), **stats)
    for filename, content in [("18796c0.bin", body),
                              ("records.json", (json.dumps({hex(VA): row}, indent=2, sort_keys=True)+"\n").encode())]:
        path = ROOT / filename
        if write:
            path.write_bytes(content)
        saved = path.read_bytes()
        normalize = v["stable"] if filename.endswith(".json") else bytes
        need(normalize(saved) == normalize(content), filename)
        print(filename, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])

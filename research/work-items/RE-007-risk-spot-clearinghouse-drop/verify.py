"""RE-007 #3916, node #115 SpotClearinghouse cleanup, first dispatcher."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PARENT = Path("research/work-items/RE-007-risk-spot-clearinghouse-dispatch")
v = runpy.run_path(str(PARENT / "verify.py"))
elf, need, name = v["elf"], v["need"], v["name"]
VA = 0x18a7e30


def build(path):
    _, parent, children = v["build"](path)
    sym, = [s for s in children if "drop_in_place$LT$state..spot_evm..SpotClearinghouse$GT$" in s]
    unit = children[sym]
    choices = {}
    for obj in sorted(path.glob("probe.*rcgu.o")):
        if ".probe." not in obj.name and ".state." not in obj.name:
            continue
        for symbol, body in elf.functions(obj.read_bytes()).items():
            choices.setdefault(symbol, []).append((body, obj))
    direct = {}
    for row in unit[1]:
        key = name(row)
        if key not in choices:
            continue
        copies = choices[key]
        local = [b for b, obj in copies if obj == unit[2]] or [b for b, _ in copies]
        need(all(x == local[0] for x in local), "conflicting copies")
        direct[key] = local[0]
    return sym, unit, direct, parent


def locations(directory, keys):
    result = {}
    for path in directory.glob("probe.probe.*rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            syms = obj.get_section_by_name(".symtab")
            for key in keys:
                sec = obj.get_section_by_name(".data.rel.ro." + key)
                if sec is None:
                    continue
                rel, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
                symbol = syms.get_symbol(rel["r_info_sym"])
                need((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 1, 0), "location RELA")
                zero, size, line, col = struct.unpack("<QQII", sec.data())
                offset = symbol["st_value"]
                source = obj.get_section(symbol["st_shndx"]).data()[offset:offset+size]
                need(zero == 0 and size == 75 and source.endswith(b"hashbrown-0.15.2/src/raw/mod.rs")
                     and key not in result, "source path")
                result[key] = line, col
    need(result.keys() == keys, "location coverage")
    return result


def corrupt(body, rel, dest, raw, va=VA, place=v["place"]):
    def reject(code, rows, targets):
        try:
            linked, _ = place(code, rows, va, targets)
        except (ValueError, struct.error):
            return
        need(linked != raw, "accepted corruption")

    for i, r in enumerate(rel):
        changed = list(dest)
        changed[i] += 1
        reject(body, rel, changed)
        damaged = bytearray(body)
        damaged[r["offset"]] ^= 1
        reject(damaged, rel, dest)
        for key in ("kind", "width", "offset", "addend"):
            rows = list(rel)
            rows[i] = {**r, key: r[key]+1}
            reject(body, rows, dest)
    reject(body, rel[:-1], dest)
    reject(body, rel, dest[:-1])
    print("rejected", 6*len(rel)+2, "additional field mutations")


USER = 0x22fa010


def account_build(root):
    obj, = root.glob("user.user.*rcgu.o")
    fs = elf.functions(obj.read_bytes())
    sym, = [k for k in fs if "drop_in_place$LT$state..book..SpotUserState$GT$" in k]
    return sym, fs[sym], obj, fs


def account_place(body, rows, va, targets):
    expected = [(41, 9, 0x64df4a0), (151, 4, 0x2441210), (204, 4, 0x2470e10),
                (233, 9, 0x64df4a0), (248, 4, 0x230cff0), (256, 4, 0x63f0a50),
                (262, 9, 0x64df4c0)]
    placed, seen = bytearray(body), {}
    for r, dest, (offset, kind, addr) in zip(rows, targets, expected, strict=True):
        need((r["offset"], r["kind"], r["width"], r["addend"], dest) ==
             (offset, kind, 4, -4, addr), "user field")
        need(body[offset:offset+4] == bytes(4) and seen.setdefault(name(r), addr) == addr,
             "user placeholder or alias")
        struct.pack_into("<i", placed, offset, addr+r["addend"]-va-offset)
    need(len(seen) == 6, "user binding count")
    return bytes(placed), seen


def account(t, node, md, root, bound):
    hits = [i.address for i in md.disasm(t.read(VA, t.fde_extent(VA)), VA)
            if i.mnemonic == "call" and i.op_str == hex(USER)]
    need(hits == [0x18a7ecd, 0x18a845d], "user xrefs")
    bucket, = [k for k in bound if bound[k] == USER]
    need("indexmap..Bucket$LT$state..User$C$state..book..SpotUserState" in bucket, "bucket")
    for addr in hits:
        print("user call", hex(addr), t.read(addr-12, 17).hex())
    sym, (body, rows), path, fs = account_build(root / "first")
    other, pair, repeat, fs2 = account_build(root / "second")
    need(sym == other and pair == (body, rows), "user repeat")
    neg, (control, fields), _, _ = account_build(root / "negative")
    need(neg == sym and (len(control), len(fields)) == (213, 6), "daily control")
    print("control no daily map root", len(control), len(fields), elf.sha(control))
    raw = t.read(USER, t.fde_extent(USER))
    dest = list(v["destinations"](md, raw, USER))
    linked, names = account_place(body, rows, USER, dest)
    stats = elf.bp.compare(body, raw, elf.strip(rows))
    need(stats["relocation_qualified"] and raw == linked, "user placement")
    print(hex(USER), len(body), "raw", stats["raw_equal_bytes"],
          "outside", stats["equal_non_relocation_bytes"])
    print("source", body.hex())
    print("target", raw.hex())
    obj, dst = v["frame"](path, sym), node.frame(USER)
    need(obj == v["frame"](repeat, sym), "repeat user frame")
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]), len(dst["sites"]), "sites")
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(obj[key] == dst[key], key)
        print(key, obj[key].hex() if isinstance(obj[key], bytes) else obj[key])
    for k, addr in names.items():
        if k in bound:
            need(bound[k] == addr, "user import")
        if k in fs:
            b, r = fs[k]
            need(fs2[k] == fs[k], "user helper")
            target = t.read(addr, t.fde_extent(addr))
            diff = None
            if len(b) == len(target):
                diff = elf.bp.compare(b, target, elf.strip(r))["non_relocation_difference_offsets"]
                if not diff:
                    for q in r:
                        if name(q) in names:
                            need(int(elf.resolve([dict(q)], target, addr)[0]["resolved"], 16)
                                 == names[name(q)], "daily shared edge")
            print("user helper", hex(addr), len(b), len(target), elf.sha(b), elf.sha(target), diff)
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        try:
            altered = account_place(bad, rows, USER, dest)[0]
        except ValueError:
            need(any(r["offset"] <= i < r["offset"]+4 for r in rows), "mutation")
        else:
            need(altered != raw, "user mutation")
    for shift in (-1, 1):
        need(t.read(USER+shift, len(raw)) != linked, "user boundary")
    corrupt(body, rows, dest, raw, USER, account_place)
    row = dict(start=USER, end=USER+len(body), target="node115", sha256=elf.TARGET_SHA256,
               symbol=sym, relocations=elf.resolve([dict(r) for r in rows], raw, USER),
               source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw), **stats)
    return row, body


def main(root, write):
    t, node = elf.Target(), v["uw"].load_target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for start, end, calls in [
        (0x197a6c0, 0x197ea63, [0x197e131, 0x197e2a6]),
        (0x1ac8460, 0x1ace15a, [0x1ac9362, 0x1acb215, 0x1acb72d, 0x1acce72,
                                0x1acdc10, 0x1acdc48, 0x1ace11f]),
    ]:
        need(start + t.fde_extent(start) == end, "caller")
        hits = [i.address for i in md.disasm(t.read(start, end-start), start)
                if i.mnemonic == "call" and i.op_str == hex(VA)]
        need(hits == calls, "xref")
        for addr in hits:
            print("xref", hex(start), hex(addr), t.read(addr-12, 17).hex())
    sym, a, left, parent = build(root / "a")
    other, b, right, again = build(root / "b")
    need(sym == other and left == right and parent[:2] == again[:2], "repeat")
    row, bound, dest = v["compare"](t, node, md, VA, sym, a, b)
    corrupt(*a[:2], dest, t.read(VA, len(a[0])))
    by_offset = {r["offset"]: addr for r, addr in zip(a[1], dest, strict=True)}
    for offset, addr in [(0x49e, 0x2500da0), (0x4dc, 0x2481490), (0x4f9, 0x18796c0),
                         (0x6a1, 0x18a6950), (0x6b0, 0x18796c0)]:
        need(by_offset[offset] == addr, "member drop")
        print("member", hex(offset-1), hex(addr), t.read(VA+offset-11, 15).hex())
    va = v["FIRST"]
    need(parent[0] == (PARENT / "197a6c0.bin").read_bytes(), "parent bytes")
    raw = t.read(va, t.fde_extent(va))
    placed, outer = v["place"](*parent[:2], va, v["destinations"](md, raw, va))
    need(placed == raw and outer[sym] == VA, "parent placement")
    common = bound.keys() & outer.keys()
    need(all(bound[k] == outer[k] for k in common), "common symbols")
    print("parent", hex(va), elf.sha(placed), "common", len(common))
    for label in ["inner", "uses"]:
        _, neg, _, _ = build(root / label)
        print("control", label, len(neg[0]), len(neg[1]), elf.sha(neg[0]))
        need(len(neg[0]) != len(a[0]), "iterator control")
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for got in sorted(set(dest) & v["GOT"].keys()):
        need(ptr[got] == v["GOT"][got], "GOT")
        print("RELATIVE", hex(got), hex(ptr[got]))
    locs = {k for k in bound if bound[k] in (0x64459b0, 0x6445938)}
    pos = locations(root / "a", locs)
    need(pos == locations(root / "b", locs), "repeat locations")
    for loc, line, col in ((0x64459b0, 2489, 9), (0x6445938, 169, 43)):
        need(loc in dest and ptr[loc] == 0x43b901 and
             elf.rodata(t, loc, 24) == struct.pack("<QQII", 0, 69, line, col) and
             elf.rodata(t, ptr[loc], 69).endswith(b"hashbrown-0.15.2/src/raw/mod.rs"), "location")
        symbol, = [k for k in locs if bound[k] == loc]
        need(pos[symbol] == (line, col), "location coordinates")
        print("hashbrown", hex(loc), hex(ptr[loc]), line, col, "path sizes", 75, 69)
    with elf.TARGET.open("rb") as fd:
        obj = ELFFile(fd)
        rel, = [r for r in obj.get_section_by_name(".rela.plt").iter_relocations()
                if r["r_offset"] == 0x64ee178]
        need(obj.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume"
             and rel["r_info_type"] == 7 and bound["_Unwind_Resume"] == 0x63f0a50, "unwind")
    matched = shared = 0
    for k, (body, rows) in left.items():
        addr = bound[k]
        actual = t.read(addr, t.fde_extent(addr))
        diff = None
        if len(actual) == len(body):
            diff = elf.bp.compare(body, actual, elf.strip(rows))["non_relocation_difference_offsets"]
            if not diff:
                matched += 1
                for r in rows:
                    if name(r) in bound:
                        observed = int(elf.resolve([dict(r)], actual, addr)[0]["resolved"], 16)
                        need(observed == bound[name(r)], "shared")
                        shared += 1
        print("helper", hex(addr), len(body), len(actual), elf.sha(body), elf.sha(actual), diff)
    print("matches", matched, len(left), "shared", shared)
    child, user = account(t, node, md, root, bound)
    for filename, content in [("18a7e30.bin", a[0]), ("22fa010.bin", user),
                              ("records.json", (json.dumps({hex(VA): row, hex(USER): child}, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE / filename
        if write:
            path.write_bytes(content)
        saved = path.read_bytes()
        normalize = v["stable"] if filename.endswith(".json") else bytes
        need(normalize(saved) == normalize(content), filename)
        print(filename, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])

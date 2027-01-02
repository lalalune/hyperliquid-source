"""RE-009 #3910. Compare both table prefixes and bind their shared helper graph."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "storage_elf", HERE.parent / "RE-009-i3910-b-hub-owners/verify.py")
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
require = elf.require

BASE, HASH, HASH_KEY, HEIGHT = 0x57C4620, 0x57C4710, 0x57C4870, 0x57C48F0
JOIN, DROP = 0x5B3DF10, 0x57D8780
ERROR, MALLOC, COPY, FREE = 0x64DF498, 0x64DF480, 0x64DF508, 0x64DF4A0
OVERFLOW, LOCATION, RESERVE = 0x64DF520, 0x64BCAE8, 0x5963A10
UNWIND = elf.UNWIND
# Entry, size, Rust symbol fragment, ordered PC-relative references.
BODIES = {
    BASE: (240, "TablePrefix4base", [ERROR, MALLOC, COPY, JOIN, FREE, ERROR, DROP, UNWIND]),
    HASH: (345, "TablePrefix9with_hash", [
        ERROR, MALLOC, COPY, MALLOC, JOIN, FREE, FREE, MALLOC, ERROR, ERROR,
        DROP, UNWIND, UNWIND, FREE, UNWIND]),
    HASH_KEY: (121, "TablePrefix8hash_key", [HASH, JOIN, FREE, DROP, UNWIND]),
    HEIGHT: (244, "TablePrefix10height_key", [
        BASE, MALLOC, JOIN, FREE, FREE, ERROR, DROP, UNWIND, UNWIND, FREE, UNWIND]),
    JOIN: (406, "slice..Concat", [
        ERROR, MALLOC, RESERVE, COPY, LOCATION, OVERFLOW, ERROR, FREE, UNWIND]),
    DROP: (48, "drop_in_place$LT$$u5b$alloc..vec..Vec$LT$u8$GT$$u3b$$u20$2", [FREE, FREE]),
}
EXTERNAL = {
    ERROR: (0x141E264, "raw_vec12handle_error"),
    MALLOC: (0x6355830, "_rjem_malloc"),
    FREE: (0x635DE30, "_rjem_sdallocx"),
    COPY: ("memcpy", "memcpy"),
    UNWIND: (UNWIND, "_Unwind_Resume"),
    RESERVE: (RESERVE, "do_reserve_and_handle"),
    OVERFLOW: (0x1681DA0, "panic_const_add_overflow"),
    LOCATION: (LOCATION, "anon."),
}
DIRECT = {*BODIES, RESERVE, UNWIND}
SITES = {0x51EB25F: HEIGHT, 0x51EB2A3: BASE, 0x51EB8E6: HASH_KEY,
         0x51EB941: HASH, 0x51EBE86: HASH_KEY, 0x51EBEE1: HASH, 0x5828B78: HEIGHT}


def imported(img, slot):
    dyn = img.elf.get_section_by_name(".rela.dyn")
    index, = [info >> 32 for va, info, _ in struct.iter_unpack("<QQq", dyn.data())
              if va == slot and info & 0xffffffff == 6]
    return img.elf.get_section(dyn["sh_link"]).get_symbol(index).name


def location(img, addr):
    n, line, col = struct.unpack("<QII", img.read(addr+8, 16))
    return [img.read(img.got[addr], n).decode(), line, col]


def unwind_info(img, frame):
    p, q = frame["fde"], frame["lsda"]
    length = int.from_bytes(img.read(p, 4), "little") + 4
    require(img.read(p+16, 1) == b"\x04", "LSDA augmentation")
    header = img.read(q, 4)
    require(header[:3] == b"\xff\xff\x01" and header[3] < 128, "call site encoding")
    return dict(cfi=img.read(p+21, length-21).rstrip(b"\0").hex(),
                call_sites=img.read(q, 4+header[3]).hex())


def check(node, row, source, target, links):
    va = row["start"]
    n, token, calls = BODIES[va]
    require(node.ends[va] == row["end"] == va+n and len(source) == n, "extent")
    require(token in row["symbol"] and links[hex(va)] == row["source_va"], "function")
    fields = row["relocations"]
    diff = elf.differences(source, target, [f["offset"] for f in fields])
    for operand, f in zip(calls, fields, strict=True):
        off = f["offset"]
        kind = 4 if operand in DIRECT else 2 if operand == LOCATION else 9
        addr, name = ((operand, BODIES[operand][1]) if operand in BODIES else EXTERNAL[operand])
        require(f["type"] == kind and name in f["symbol"], "callee")
        require(elf.dest(target, va, off) == operand == f["target_operand"], "target field")
        if kind == 9 and operand != COPY:
            require(node.got[operand] == addr, "GOT")
        require(f["target_destination"] == addr, "target referent")
        src = elf.dest(source, row["source_va"], off)
        require(src == f["source_operand"], "source field")
        require(f["source_destination"] == links[hex(operand)], "source referent")
        if kind != 9:
            require(src == f["source_destination"], "direct")
        if operand == DROP:
            require(f["section_base"] + f["addend"] + 4 == src, "section relocation")
        else:
            require(f["addend"] == -4, "addend")
    return diff


def compare(node, path):
    src = elf.Image(path.read_bytes())
    syms = src.elf.get_section_by_name(".symtab")
    funcs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    rels = list(src.elf.get_section_by_name(".rela.text").iter_relocations())
    frames = [{r["start"]: r for r in elf.eh_frame_records(i.data)[1]} for i in [node, src]]
    links, records, bodies = {}, [], bytearray()

    def fields(a, size):
        return sorted([r for r in rels if a <= r["r_offset"] < a+size], key=lambda r: r["r_offset"])

    for va, (n, token, calls) in BODIES.items():
        sym, = [s for s in funcs if token in s.name and s["st_size"] == n]
        a = sym["st_value"]
        require(frames[1][a]["end"] == a+n, "rebuilt FDE")
        require(links.setdefault(hex(va), a) == a, "shared function")
        data = src.read(a, n)
        target = node.read(va, n)
        refs = []
        for operand, r in zip(calls, fields(a, n), strict=True):
            off = r["r_offset"]-a
            callee = syms.get_symbol(r["r_info_sym"])
            direct = elf.dest(data, a, off)
            addr = operand if operand in BODIES else EXTERNAL[operand][0]
            kind = r["r_info_type"]
            ref = dict(offset=off, type=kind, addend=r["r_addend"], source_operand=direct,
                       target_operand=operand, target_destination=addr)
            if operand == DROP:
                section = src.elf.get_section(callee["st_shndx"])
                require(callee["st_info"]["type"] == "STT_SECTION" and section.name == ".text",
                        "local symbol")
                ref["section_base"] = section["sh_addr"]
                callee, = [s for s in funcs if s["st_value"] == direct]
            if operand == COPY:
                linked = imported(src, direct)
                require(linked == "memcpy", "import")
            elif operand == UNWIND:
                linked = direct
                src.unwind(linked)
            else:
                linked = src.got[direct] if kind == 9 else direct
                require(linked == callee["st_value"], "linked symbol")
                if operand == LOCATION:
                    require(location(src, linked) == location(node, operand), "diagnostic")
                elif operand not in BODIES:
                    size = node.ends[addr]-addr
                    require(callee["st_size"] == size, "helper extent")
                    skips = [h["r_offset"]-linked for h in fields(linked, size)]
                    elf.differences(src.read(linked, size), node.read(addr, size), skips)
                    ref.update(helper_size=size, helper_fields=skips)
            require(links.setdefault(hex(operand), linked) == linked, "inconsistent binding")
            refs.append(dict(ref, source_destination=linked, symbol=callee.name))
        row = dict(start=va, end=va+n, source_va=a, symbol=sym.name, source_offset=len(bodies),
                   relocations=refs, source_body_sha256=elf.sha(data), target_body_sha256=elf.sha(target))
        if va in (BASE, HASH):
            row["unwind"] = unwind_info(src, frames[1][a])
            require(row["unwind"] == unwind_info(node, frames[0][va]), "unwind")
        diff = check(node, row, data, target, links)
        records.append(dict(row, raw_difference_offsets=diff, raw_equal_bytes=n-len(diff)))
        bodies.extend(data)
    return dict(target_sha256=elf.SHA, records=records, links=links,
                overflow_location=location(node, LOCATION)), bytes(bodies)


def replay(node, report, data):
    require(report["target_sha256"] == elf.SHA, "digest")
    require(report["overflow_location"] == location(node, LOCATION), "location")
    require(imported(node, COPY) == report["links"][hex(COPY)] == "memcpy", "import")
    node.unwind(UNWIND)
    for site, dest in SITES.items():
        op = node.read(site, 5)
        require(op[0] == 0xe8 and elf.dest(op, site, 1) == dest, "caller")
    frames = {f["start"]: f for f in elf.eh_frame_records(node.data)[1]}
    pos = 0
    for va, row in zip(BODIES, report["records"], strict=True):
        n = BODIES[va][0]
        require(row["start"] == va and row["source_offset"] == pos, "record")
        source, target = data[pos:pos+n], node.read(va, n)
        diff = check(node, row, source, target, report["links"])
        require(row["source_body_sha256"] == elf.sha(source) and
                row["target_body_sha256"] == elf.sha(target) and
                row["raw_difference_offsets"] == diff and row["raw_equal_bytes"] == n-len(diff),
                "raw comparison")
        print(f"{va:#x} {n-len(diff)}/{n} raw, {len(row['relocations'])} bindings,",
              "prefix" if va in (BASE, HASH) else "context only")
        if va in (BASE, HASH):
            require(unwind_info(node, frames[va]) == row["unwind"], "unwind")
        pos += n
    require(len(data) == pos, "trailing bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = elf.target()
    records, bodies = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        report, data = compare(node, args.elf)
        if args.record:
            records.write_text(json.dumps(report, indent=2) + "\n")
            bodies.write_text(data.hex() + "\n")
        require(report == json.loads(records.read_text()) and data == bytes.fromhex(bodies.read_text()),
                "build changed")
    replay(node, json.loads(records.read_text()), bytes.fromhex(bodies.read_text()))

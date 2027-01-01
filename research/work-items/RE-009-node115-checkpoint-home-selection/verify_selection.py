"""RE-009. Recover the #115 home-to-checkpoint boundary in both exact scans and the latest scan."""
import argparse
from copy import copy
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed

EXACT = 0x25d3f20, 0x59ffa30
LATEST = 0x4468e30
FILE = 0x1500d20
SCANS = {
    EXACT[0]: (0x25eb3b0, 0x6432db8, 0x25d43c6),
    EXACT[1]: (0x5a2edc0, 0x64b7e78, 0x59ffed6),
    LATEST: (0x44dbed0, 0x648b948, 0x44692a6),
}
SLOTS = {
    0x64df6e8: 0x141e3a0, 0x64df6f0: 0x1680500, 0x64e0928: 0x1500a60,
    0x64df4b0: 0x5ca84b0, 0x64df4c0: 0x1680cab, 0x64df9f0: 0x5c87d50,
    0x64e0968: 0x1501290, 0x64e0950: FILE, 0x64e0930: 0x5c9c810,
}


def validate(image):
    rel = image.relative()
    for slot, callee in SLOTS.items():
        require(rel[slot] == callee, f"callee at {slot:#x}")
    for addr, expected in [(0x434739, b"\xc0\x0b/checkpoint\0"), (0x43b857, b"\xc0\0"),
                           (0x44bb44, b"\xc0\x14/CHECKPOINT_COMPLETE\0"),
                           (FILE+0xbf, bytes.fromhex("234424483d00800000"))]:
        require(at(image, addr, len(expected)) == expected, f"data at {addr:#x}")
    for va, (fmt, loc, first) in SCANS.items():
        is_exact = va in EXACT
        if is_exact:
            for off, raw in [(0x11, "48899424e8000000"), (0xa42, "488bac24e8000000"),
                             (0xaaf, "483968f874cb")]:
                require(at(image, va+off, len(raw)//2) == bytes.fromhex(raw), "requested height")
        require(image.location(loc, rel) == ("db/src/db_home.rs", 21, 24), "directory list")
        for site, opcode, addr in [
            (va+(0x36 if is_exact else 0x20), "488d05", fmt),
            (va+(0x42 if is_exact else 0x2c), "488d35", 0x434739),
            (va+(0x59 if is_exact else 0x43), "ff15", 0x64df6e8),
            (va+(0x75 if is_exact else 0x5f), "ff15", 0x64e0928),
            (va+(0x7f if is_exact else 0x69), "488d0d", loc),
            (va+(0x91 if is_exact else 0x7e), "ff15", 0x64e0968),
            (fmt+0x13, "488d05", 0x1696d50), (fmt+0x26, "488d15", 0x43b857),
            (fmt+0x32, "ff15", 0x64df6f0), (first-0x22, "488d35", 0x44bb44),
            (first, "ff15", 0x64e0950), (first+0x50, "e8", 0x1696b90),
            (first+0x62, "ff15", 0x64e0950),
        ]:
            require(relative(image, site, bytes.fromhex(opcode)) == addr, f"edge at {site:#x}")
        require(at(image, first+0x4b, 5) == b"\xbe\x02\0\0\0", "EVM selector")
        require(at(image, first+6, 4) == bytes.fromhex("84c07417"), "marker fallback")
    require(relative(image, 0x15021b5, b"\xe8") == 0x1500b90, "error edge")
    require(relative(image, 0x1500bc1, b"\x48\x8d\x3d") == 0x431532, "error template")
    require(at(image, 0x431532, 19) == b"\x0censure_dirs \xc0\x02: \xc0\0", "message")
    for site in (FILE+0x1d, FILE+0x92):
        require(relative(image, site, b"\xff\x15") == 0x64e0930, "metadata")
    require(relative(image, 0x1693036, b"\xff\x15") == 0x64e0950, "retry")


def decoded(image, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    end = image.exact_fde(start)[1]
    data = at(image, start, end-start)
    instructions = list(md.disasm(data, start))
    require(sum(i.size for i in instructions) == len(data), "partial decode")
    return dict(start=start, end=end, sha256=sha(data), instructions=len(instructions)), instructions


def compare_scans(image):
    (left, a), (right, b), (latest, _) = [decoded(image, start) for start in SCANS]
    require(len(a) == len(b) == 762, "scan size")
    operands = []
    for x, y in zip(a, b):
        require(x.address-left["start"] == y.address-right["start"] and
                x.size == y.size and x.id == y.id, "instruction drift")
        if x.bytes == y.bytes:
            continue
        if x.disp_size == y.disp_size == 4 and all(any(
            op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
            for op in ins.operands) for ins in (x, y)
        ):
            off = x.disp_offset
            require(y.disp_offset == off, "RIP field")
            targets = [i.address+i.size+i.disp for i in (x, y)]
        else:
            require(x.mnemonic in ("call", "jmp") and x.imm_size == y.imm_size == 4 and
                    x.imm_offset == y.imm_offset, "unexpected operand")
            off = x.imm_offset
            targets = [i.operands[0].imm for i in (x, y)]
        require(x.bytes[:off] == y.bytes[:off] and x.bytes[off+4:] == y.bytes[off+4:], "other bytes")
        operands.append(dict(left=x.address, right=y.address, offset=off, targets=targets))
    require(sum(p["targets"][0] != p["targets"][1] for p in operands) == 23, "distinct targets")
    return [left, right, latest], operands


def record(image, directory):
    validate(image)
    scans, operands = compare_scans(image)
    binary = directory.parent / "probe"
    stem, = [p.name for p in directory.glob("probe-*") if p.samefile(binary)]
    objects = []
    for file in sorted(directory.glob(stem+".markers-*.markers.*.o")):
        data = file.read_bytes()
        if data.startswith(b"\x7fELF"):
            objects.append(Object(data))

    def function(tag):
        hits = [(obj, sec) for obj in objects for sec, (name, _, _) in obj.functions.items()
                if tag in name]
        require(len(hits) == 1, f"{tag} candidates {len(hits)}")
        return hits[0]

    obj, sec = function("14checkpoint_dir17h")
    refs = list(obj.edges(sec))
    fmt, = [ref[3] for ref in refs if "Display" in ref[3][0]]
    require(fmt[2] == 0, "display function")
    display = (obj, fmt[1]) if fmt[1] else function(fmt[0])
    slots = {
        0x64e0930: "metadata", 0x64df9f0: "Once4call", 0x64df4c0: "panic_in_cleanup",
        0x150c590: "io..error..Error", 0x63f0a50: "_Unwind_Resume", 0x64df508: "memcpy",
        0x64f01d8: "BUILD_MODE", 0x64f01c0: "BUILD_MODE", 0x63fe250: "anon", 0x63fe278: "anon",
        0x15ebba0: "Display", 0x64df4b0: "Error", 0x150d950: "format_err",
        0x1696d50: "Display", 0x64df6f0: "4core3fmt5write",
    }
    require(import_name(image, 0x64df508) == "memcpy", "import")
    rows, bodies = [], bytearray()
    for role, addr, (obj, sec) in [
        ("parent", 0x15020f0, function("11ensure_dirs17h")),
        ("error", 0x1500b90, function("11ensure_dirs28")),
        ("is_file", FILE, function("7is_file17h")),
        ("is_dir", 0x1500a60, function("6is_dir17h")),
        *(("display", addr, display) for addr, _, _ in SCANS.values()),
    ]:
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(addr)
        target = at(image, addr, end-addr)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        matched = result and result["relocation_qualified"]
        bindings = []
        if matched:
            for off, kind, add, (label, key, pos) in obj.edges(sec):
                dest = addr+off+4+signed(target, off)
                require(kind in (2, 4, 9) and add in (-4, 20), "operand")
                edge = dict(offset=off, symbol=label, destination=hex(dest))
                if dest == 0x431532:
                    if not key:
                        owner, key, pos = next((o, k, n) for o in objects for sym, k, n in o.labels
                                               if sym == label and k)
                    else:
                        owner = obj
                    require(owner.data[key][pos:pos+19] == at(image, dest, 19), "error message")
                elif dest == 0x43b857:
                    require(obj.data[key][pos:pos+2] == b"\xc0\0", "string format")
                else:
                    require(slots[dest] in label, f"operand {dest:#x}")
                if kind == 9 and dest != 0x64df508:
                    edge["callee"] = hex(image.relative()[dest])
                bindings.append(edge)
            changed = bytearray(code)
            changed[0] ^= 1
            require(not compare(changed, target, masks)["relocation_qualified"], "entry change")
        rows.append(dict(start=addr, end=end, role=role, symbol=name, target_hex=target.hex(),
                         source_size=len(code), source_offset=len(bodies), target_body_sha256=sha(target),
                         source_body_sha256=sha(code), relocations=masks, bindings=bindings, comparison=result))
        bodies.extend(code)
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x1500a60}
    windows = [dict(start=r["start"], end=r["end"]) for r in rows
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, scans=scans, operands=operands, records=rows, windows=windows), bodies.hex()+"\n"


def controls(image):
    mutant = copy(image)
    mutant.blob = bytearray(image.blob)
    changes = [0x431533, 0x15021b6, 0x43473b, 0x44bb46, 0x43b857, FILE+0xc5, 0x1693038]
    for start, (fmt, _, marker) in SCANS.items():
        changes += [fmt+0x16, start+(0x45 if start in EXACT else 0x2f), marker+2,
                    marker+9, marker+0x4c, marker+0x64]
    for start in EXACT:
        changes += [start+0x13, start+0xa45, start+0xab2]
    for va in changes:
        index = image.offset(va)
        mutant.blob[index] ^= 1
        try:
            validate(mutant)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted change at {va:#x}")
        mutant.blob[index] ^= 1
    print(len(changes), "mutated operands, key fields, data and branches rejected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    report, bodies = record(image, args.directory)
    print(SHA256, "Capstone", cs.__version__)
    print(report["scans"])
    print(len(report["operands"]), "different operands across exact scans, 23 change destinations")
    controls(image)
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["role"], row["source_size"], row["end"]-row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
    for name, text in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)


if __name__ == "__main__":
    main()

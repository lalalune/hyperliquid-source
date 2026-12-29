"""Static node #115 comparison. No linking or execution of the probe."""
from pathlib import Path
import argparse
import io
import json
import re
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
READER = Path("research/work-items/RE-012-info-query-cleanup-115/census.py")
Q = runpy.run_path(str(READER))
sha, require, md = Q["sha"], Q["require"], Q["MD"]
VA, END, CALLER = 0x2379DC0, 0x237A1B7, 0x2A5B8C0
# Compiler symbol fragments, AMD64 relocation type and target-side placement.
BIND = {
    "7produce17h": (4, 0x2A918F0),
    "memcpy": (9, 0x64DF508),
    "_rjem_malloc": (9, 0x64DF480),
    "do_reserve_and_handle": (4, 0x231E050),
    ".data.rel.ro.": (2, 0x64768D8),
    "unwrap_failed": (9, 0x64DF830),
    "handle_error": (9, 0x64DF498),
    "drop_in_place$LT$spot_collect..Row": (4, 0x2311400),
    "drop_in_place$LT$alloc..vec..Vec": (4, 0x2315400),
    "_Unwind_Resume": (4, 0x63F0A50),
}


def relocations(elf, sec):
    table = elf.get_section_by_name(".rela" + sec)
    syms = elf.get_section(table["sh_link"])
    for rel in table.iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield rel["r_offset"], rel["r_info_type"], name, rel["r_addend"]


def read_object(build):
    objects = []
    for path in (build / "release/deps").glob("spot_collect-*.spot_collect.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if "spec_from_iter" in sym.name and sym["st_size"]:
                sec = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"], "extent")
                objects.append((elf, sec))
    (elf, sec), = objects
    code = sec.data()
    fields, placed = [], bytearray(code)
    for off, kind, name, addend in relocations(elf, sec.name):
        (expected, dest), = [v for k, v in BIND.items() if k in name]
        require(kind == expected and addend == -4 and code[off:off+4] == bytes(4), name)
        struct.pack_into("<i", placed, off, dest + addend - (VA + off))
        fields.append(dict(offset=off, symbol=name, kind=kind, addend=addend, dest=hex(dest)))
    require(len(fields) == 20 and len({r["dest"] for r in fields}) == len(BIND), "coverage")
    rel = list(relocations(elf, ".eh_frame"))
    pc, = [off for off, kind, name, a in rel if kind == 2 and name == sec.name and not a]
    lsda = sec.name.replace(".text.", ".gcc_except_table.")
    require((pc+9, 2, lsda, 0) in rel, "LSDA association")
    frame = elf.get_section_by_name(".eh_frame").data()
    size = struct.unpack_from("<I", frame, pc-8)[0] + 4
    require(struct.unpack_from("<IB", frame, pc+4) == (len(code), 4), "FDE extent")
    return (sec.name, code, fields, bytes(placed), frame[pc+13:pc-8+size],
            elf.get_section_by_name(lsda).data())


def inspect(node):
    caller = node.instructions(CALLER)
    sites = [hex(i.address) for i in caller if i.mnemonic == "call" and i.op_str == hex(VA)]
    require(sites == ["0x2a5ba85", "0x2a5bcd9"], "spot deployment calls")
    require(node.frame(VA)["end"] == END, "target FDE")
    # Validate dynamic slots and the source location reached on both bounds failures.
    elf = ELFFile(io.BytesIO(node.data))
    rel = elf.get_section_by_name(".rela.dyn")
    dyn = {va: (info, add) for va, info, add in struct.iter_unpack("<QQq", rel.data())
           if va in {0x64DF508, 0x64DF480, 0x64DF498, 0x64DF830, 0x64768D8}}
    require(dyn == {0x64DF508: (7 << 32 | 6, 0), 0x64DF480: (8, 0x6355830),
                    0x64DF498: (8, 0x141E264), 0x64DF830: (8, 0x1680C10),
                    0x64768D8: (8, 0x432B6F)}, "dynamic relocations")
    require(elf.get_section(rel["sh_link"]).get_symbol(7).name == "memcpy", "copy import")
    require(node.read(0x64768E0, 16, ".data.rel.ro") == struct.pack("<QII", 19, 119, 33)
            and node.read(0x432B6F, 19, ".rodata").endswith(b"l1/src/spot_meta.rs"), "location")
    prefixes = {}
    for i, ins in enumerate(caller):
        if hex(ins.address) not in sites:
            continue
        seq = caller[i-13:i+1]
        prefixes[hex(ins.address)] = [[hex(x.address), x.bytes.hex(), x.mnemonic, x.op_str]
                                       for x in seq]
        require([x.op_str.split(",")[0] for x in seq[-11:-3]] ==
                ["xmm0", "xmmword ptr [rsp + 0xb8]", "qword ptr [rsp + 0xb0]",
                 "qword ptr [rsp + 0xd0]", "qword ptr [rsp + 0xd8]", "qword ptr [rsp + 0xe0]",
                 "qword ptr [rsp + 0xe8]", "qword ptr [rsp + 0xf0]"], "capture writes")
        require(seq[-3].op_str == "rdi, [rsp + 0x38]" and seq[-2].op_str == "rsi, [rsp + 0xb0]",
                "return and iterator pointers")
    return dict(incoming=sites, prefixes=prefixes, slots={hex(k): v for k, v in dyn.items()},
                frames={hex(a): node.frame(a) for a in
                        [CALLER, VA, 0x2A918F0, 0x231E050, 0x2311400, 0x2315400]})


def check_instructions(actual, placed):
    # Descriptive operand check only. Preserve every changed byte.
    rows = []
    for x, y in zip(md.disasm(actual, VA), md.disasm(placed, VA), strict=True):
        require((x.address, x.size, x.mnemonic) == (y.address, y.size, y.mnemonic), "decode")
        if x.bytes == y.bytes:
            continue
        require(0x2379F7A <= x.address < 0x237A0F4, "outside second scan")
        swapped = re.sub(r"\br(?:12|15)\b", lambda m: {"r12": "r15", "r15": "r12"}[m[0]], x.op_str)
        require(swapped != x.op_str and swapped == y.op_str, "unexpected operand difference")
        rows.append([hex(x.address), x.mnemonic, x.op_str, y.op_str])
    return rows


AMOUNTS = 0x24C5280
BUILDER, TREE, RING = 0x2A918F0, 0x35BD800, 0x455BE80


def search_bodies(node, build):
    """Check three full helper functions, including the object FDE associations."""
    result = {}
    for path in (build / "release/deps").glob("spot_collect-*.spot_collect.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name == "UNITS" and sym["st_size"]:
                table = elf.get_section(sym["st_shndx"])
                raw = table.data()
                require(sym["st_value"] == 0 and sym["st_size"] == len(raw) == 2048,
                        "scale symbol")
                require(raw == node.read(0x7CAB68, len(raw), ".rodata"), "scale bytes")
                words = struct.unpack("<256d", raw)
                different = [i for i, v in enumerate(words) if v != float(10**i)]
                require(words[0] == 1 and words[-1] == 1e255 and
                        len(different) == 195 and different[0] == 25, "scale control")
                result["units"] = dict(va="0x7cab68", raw_equal=len(raw),
                                       sha256=sha(raw), first_difference=different[0],
                                       differing_powers=len(different),
                                       samples={str(i): words[i].hex() for i in (0, 24, 25, 255)})
            if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                continue
            sec = elf.get_section(sym["st_shndx"])
            if "7produce17h" in sym.name:
                require("projection" not in result, "duplicate projection")
                refs = list(relocations(elf, sec.name))
                require(any(r[2] == "finish_row" for r in refs), "missing boundary")
                constants = {}
                for label, va in [(".LCPI0_0", 0x451210), (".LCPI0_1", 0x450170)]:
                    symref, = elf.get_section_by_name(".symtab").get_symbol_by_name(label)
                    data = elf.get_section(symref["st_shndx"]).data()
                    off = symref["st_value"]
                    require(data[off:off+16] == node.read(va, 16, ".rodata"), label)
                    constants[hex(va)] = data[off:off+16].hex()
                require({"UNITS", ".LCPI0_0", ".LCPI0_1"} <= {r[2] for r in refs}, "data xrefs")
                result["conversion_constants"] = constants
                result["projection"] = dict(symbol=sym.name, compiler=sec.data().hex(),
                                            bytes=len(sec.data()), relocations=refs)
                continue
            if "11search_tree17h" in sym.name:
                # The scalar map has a different tree instantiation. Its target
                # descent is inline, so only compare the membership tree here.
                if not any(i.mnemonic == "movzx" and "[rsi + 0x1c2]" in i.op_str
                           for i in md.disasm(sec.data(), 0)):
                    continue
                addr = TREE
            elif "16binary_search_by17h" in sym.name:
                addr = RING if sym["st_size"] == 284 else AMOUNTS
            else:
                continue
            require(hex(addr) not in result, "duplicate search")
            code = sec.data()
            require(sym["st_value"] == 0 and sym["st_size"] == len(code), "symbol extent")
            require(elf.get_section_by_name(".rela" + sec.name) is None, "unexpected reference")
            require(code == node.code(addr), "search bytes")
            require(code != node.read(addr+1, len(code), ".text"), "shifted search")
            require(node.frame(addr)["lsda"] is None, "unexpected search LSDA")
            frame = elf.get_section_by_name(".eh_frame").data()
            pc, = [off for off, kind, name, a in relocations(elf, ".eh_frame")
                   if kind == 2 and name == sec.name and not a]
            size = struct.unpack_from("<I", frame, pc-8)[0] + 4
            require(struct.unpack_from("<IB", frame, pc+4) == (len(code), 0), "search FDE")
            cfi = frame[pc+9:pc-8+size]
            print(hex(addr), cfi.hex(), node.cfi(addr).hex())
            require(cfi == node.cfi(addr) == bytes(3),
                    "search CFI padding")
            result[hex(addr)] = dict(frame=node.frame(addr), symbol=sym.name,
                                     compiler=code.hex(), raw_equal=len(code),
                                     target_sha256=sha(node.code(addr)), cfi=cfi.hex(),
                                     target_cfi=node.cfi(addr).hex())
    require(set(result) == {"projection", "units", "conversion_constants", hex(TREE), hex(RING), hex(AMOUNTS)}, "search coverage")
    print("search helpers raw equal", [result[hex(a)]["raw_equal"] for a in (TREE, RING, AMOUNTS)],
          "partial projection size", result["projection"]["bytes"])
    refs = {r[2] for r in result["projection"]["relocations"]}
    require(all(result[hex(a)]["symbol"] in refs for a in (RING, AMOUNTS)), "deque calls")
    return result


def skip_path(node):
    """Follow the branches in the one bounded scan. Helper outcomes are inputs."""
    body = node.code(BUILDER)
    require(len(body) == 4201, "row builder extent")
    ins = {i.address: i for i in node.instructions(BUILDER)}
    for site, dest in [(0x2A920E2, TREE), (0x2A92106, RING), (0x2A92352, AMOUNTS)]:
        require(ins[site].mnemonic == "call" and Q["direct"](ins[site]) == dest, "lookup edge")
    for addr, op in {
        0x2A91960: "qword ptr [rsp + 0x48], rdi",
        0x2A92025: "rcx, qword ptr [rbx + 0x60]",
        0x2A9204F: "rbx, qword ptr [rbx + 0x58]",
        0x2A9207E: "r15, qword ptr [rax + 0x10]",
        0x2A920A0: "r12, 8",
        0x2A920B4: "rax, qword ptr [rax + r12]",
        0x2A920C0: "rax, 0x8000000000000000",
        0x2A920E7: "byte ptr [rsp + 0x130], 0",
        0x2A9210B: "rax, rax",
        0x2A92110: "r12, qword ptr [rsp + 0x48]",
        0x2A92115: "qword ptr [r12], 2",
        0x2A922B0: "r14, qword ptr [rcx + 0x590]",
        0x2A92369: "rdx, qword ptr [rcx + 0x5a8]",
        0x2A92390: "rdx, 4",
        0x2A923B3: "xmm0, qword ptr [rax]",
        0x2A923CE: "eax, byte ptr [rcx + rax + 0x49]",
        0x2A923E6: "xmm1, qword ptr [rcx + rax*8]",
        0x2A923EB: "ebx, 1",
        0x2A92400: "ebx, ebx",
        0x2A92652: "qword ptr [r12 + 8], xmm1",
        0x2A9264E: "qword ptr [r12], rbx",
    }.items():
        require(ins[addr].op_str == op, "operand " + hex(addr))

    for addr, dest in [(0x2A923B7, 0x451210), (0x2A923BE, 0x450170),
                       (0x2A923DF, 0x7CAB68), (0x2A924E6, 0x7CAB68)]:
        i = ins[addr]
        require("rip" in i.op_str and addr + i.size + i.disp == dest, "data destination")

    def edge(addr, zero, flipped):
        branch = ins[addr]
        require(branch.mnemonic in ("je", "jne"), "unexpected predicate")
        taken = (branch.mnemonic == "je") == zero
        return int(branch.op_str, 16) if taken != (addr == flipped) else addr + branch.size

    def check(flipped=None):
        require(edge(0x2A922CA, True, flipped) == 0x2A92400, "no amount root")
        require(edge(0x2A9235B, False, flipped) == 0x2A92402, "amount miss")
        require(edge(0x2A92049, True, flipped) == 0x2A92196, "empty keys")
        require(edge(0x2A92049, False, flipped) == 0x2A9204F, "nonempty keys")
        require(edge(0x2A920AE, True, flipped) == 0x2A921A7, "exhaustion")
        require(edge(0x2A920AE, False, flipped) == 0x2A920B4, "next key")
        require(edge(0x2A920CD, True, flipped) == 0x2A920CF, "tree")
        require(edge(0x2A920CD, False, flipped) == 0x2A92100, "ring")
        require(edge(0x2A920D6, True, flipped) == 0x2A920A0, "null root")
        for addr in (0x2A920EF, 0x2A9210E):
            require(edge(addr, False, flipped) == 0x2A920A0, "miss")
            hit = edge(addr, True, flipped)
            if ins[hit].mnemonic == "jmp":
                hit = Q["direct"](ins[hit])
            require(hit == 0x2A92110, "hit")

    check()
    controls = [0x2A92049, 0x2A920AE, 0x2A920CD, 0x2A920D6, 0x2A920EF, 0x2A9210E,
                0x2A922CA, 0x2A9235B]
    for addr in controls:
        try:
            check(addr)
        except ValueError:
            continue
        raise ValueError("accepted inverted decision")
    return dict(frame=node.frame(BUILDER), target_sha256=sha(body),
                rejected_inversions=list(map(hex, controls)),
                scan=[[hex(a), i.bytes.hex(), i.mnemonic, i.op_str] for a, i in ins.items()
                      if 0x2A9201D <= a < 0x2A921C1 or 0x2A922A8 <= a < 0x2A92411
                      or 0x2A9263A <= a <= 0x2A926DF])


def compare(build):
    node = Q["Image"](Q["NODE"])
    result = inspect(node)
    result.update(lookup=search_bodies(node, build), builder=skip_path(node))
    name, code, fields, placed, cfi, lsda = read_object(build)
    actual = node.code(VA)
    require(len(code) == len(actual) == 1015 and len(node.instructions(VA)) == 208, "size")
    diffs = [i for i, (a, b) in enumerate(zip(actual, placed)) if a != b]
    rows = check_instructions(actual, placed)
    require(len(rows) == len(diffs) == 12, "register difference count")
    sites, native = node.sites(VA)
    print("placed differences", diffs, "CFI", cfi.hex(), node.cfi(VA).hex(),
          "LSDA", lsda.hex(), native)
    require(cfi == node.cfi(VA) + bytes(4) and lsda == bytes.fromhex(native).ljust(52, b"\0"), "exception metadata")
    def verify_fields(candidate):
        for f in fields:
            off = f["offset"]
            require(candidate[off:off+4] == actual[off:off+4], "bad placement")

    verify_fields(placed)
    for field in fields:
        off = field["offset"]
        changed = bytearray(placed)
        changed[off] ^= 1
        try:
            verify_fields(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted bad reference at {off}")
    require(actual != node.read(VA+1, len(actual), ".text"), "boundary")
    for addr in [0x2379E46, 0x2379E66, 0x2379E9C, 0x2379EBC, 0x237A07C]:
        bad = bytearray(placed)
        bad[addr-VA + (bad[addr-VA] == 15)] ^= 1
        try:
            check_instructions(actual, bytes(bad))
        except ValueError:
            continue
        raise ValueError(f"accepted branch mutation at {addr:#x}")
    inputs = {str(p.name): sha(p.read_bytes()) for p in
              [HERE / s for s in ("Cargo.toml", "Cargo.lock", "src/lib.rs", "compare.py")] + [READER]}
    result.update(target=Q["SHA"], inputs=inputs, symbol=name, compiler=code.hex(),
                  target_body=actual.hex(), placed=placed.hex(), relocations=fields,
                  raw_equal_bytes=sum(a == b for a, b in zip(code, actual)),
                  placed_equal_bytes=len(actual)-len(diffs), differences=diffs, operands=rows,
                  cfi=cfi.hex(), target_cfi=node.cfi(VA).hex(), lsda=lsda.hex(), target_lsda=native, sites=sites)
    print("unplaced", result["raw_equal_bytes"], "placed", result["placed_equal_bytes"],
          "of", len(code), "changed instructions", len(rows))
    return json.dumps(result, indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = compare(args.build)
    dest = HERE / "comparison.json"
    if args.write:
        dest.write_text(data, encoding="utf-8")
    else:
        require(dest.read_text(encoding="utf-8") == data, "record drift")

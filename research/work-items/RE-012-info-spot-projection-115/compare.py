"""RE-012 #3921. Offline comparison of the nested spotDeployState projection."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-info-spot-selector-115/compare.py"
prior = runpy.run_path(str(BASE))
q, relocs = prior["Q"], prior["relocations"]
require, sha, md = q["require"], q["sha"], q["MD"]
ROW, OUTER, INNER = 0x2A918F0, 0x24CC980, 0x24C65E0
BY_ADDRESS, BY_INDEX = 0x2380B20, 0x235E980
KEY, SCALE, CMP = 0x604F50, 0x7CAB68, 0x64DFB50


def destination(i):
    if "rip" in i.op_str:
        return i.address + i.size + i.disp
    return int(i.op_str, 16)


def observe(node):
    elf = ELFFile(io.BytesIO(node.data))
    table = elf.get_section_by_name(".rela.dyn")
    slots = {CMP: (12 << 32 | 6, 0), 0x64E71C8: (8, 0x3BF9D10),
             0x64E5050: (8, 0x421B2E0), 0x64DF4A0: (8, 0x635DE30)}
    actual = {k: (v, w) for k, v, w in struct.iter_unpack("<QQq", table.data()) if k in slots}
    require(actual == slots, "GOT")
    require(elf.get_section(table["sh_link"]).get_symbol(12).name == "memcmp", "import")
    require(node.read(KEY, 20, ".rodata") == b"\xff"*20, "special address")
    require(node.read(0x459510, 8, ".rodata") == struct.pack("<d", 100000.), "fixed divisor")
    ins = {i.address: i for i in node.instructions(ROW)}
    calls = {0x2A91A13: OUTER, 0x2A91AD0: INNER, 0x2A91D9B: BY_ADDRESS,
             0x2A91E94: BY_INDEX, 0x2A91F93: 0x2387B20, 0x2A92014: 0x64E71C8,
             0x2A921D9: 0x64E5050}
    for a, dest in calls.items():
        require(ins[a].mnemonic == "call" and destination(ins[a]) == dest, "call " + hex(a))
    for a, dest in {0x2A91AC6: KEY, 0x2A91BDE: KEY, 0x2A91B96: CMP,
                    0x2A91B1B: 0x451210, 0x2A91B22: 0x450170, 0x2A924E6: SCALE,
                    0x2A92429: 0x46EA12, 0x2A9269C: 0x459510}.items():
        require(destination(ins[a]) == dest, "data " + hex(a))
    operands = {
        0x2A9193E: "rbx, qword ptr [rbp + 0x570]", 0x2A919B1: "rdi, rdx, 0x58",
        0x2A91A78: "rdx, qword ptr [rbp + 0x588]", 0x2A91A9F: "rcx, [rdx + rdx*2]",
        0x2A91AA3: "rcx, 5", 0x2A91AAB: "r12, 8", 0x2A91AEA: "rdx, qword ptr [r12 + 0x18]",
        0x2A91B0B: "rdx, 5", 0x2A91B13: "rbx, 0x18", 0x2A91B17: "xmm0, qword ptr [rbx]",
        0x2A91B36: "xmmword ptr [rsp + 0x80], xmm1", 0x2A91BD9: "edx, 0x14",
        0x2A91DA0: "rax, qword ptr [r12 + 0x20]", 0x2A91E99: "rbx, qword ptr [r12 + 0x40]",
        0x2A91FB0: "r14, 0x14", 0x2A92297: "xmm0, qword ptr [rbx + 0x118]",
        0x2A924AC: "eax, byte ptr [rdi + rax + 0x49]", 0x2A9250A: "xmm0, xmmword ptr [rsp + 0x80]",
        0x2A92513: "xmm0, qword ptr [rdi + rax*8]", 0x2A92688: "qword ptr [r12 + 0xc0], rax",
        0x2A926A4: "qword ptr [r12 + 0xc8], xmm0", 0x2A926B7: "qword ptr [r12 + 0xd0], xmm0",
    }
    for a, op in operands.items():
        require(ins[a].op_str == op, "operand " + hex(a))
    decisions = {0x2A9199B: ("je", 0x2A91CA6), 0x2A91A44: ("jne", 0x2A91CDC),
                 0x2A91A7F: ("jae", 0x2A91FFA), 0x2A91AC0: ("je", 0x2A91B71),
                 0x2A91AE4: ("jne", 0x2A91C3E), 0x2A91AEF: ("jae", 0x2A91C3E),
                 0x2A91B86: ("je", 0x2A91C3E), 0x2A91C0B: ("je", 0x2A91B17),
                 0x2A91C26: ("jb", 0x2A91B3F), 0x2A91F9B: ("je", 0x2A91FB6)}
    for a, expected in decisions.items():
        i = ins[a]
        require((i.mnemonic, destination(i)) == expected, "branch")
        bad = bytearray(i.bytes)
        bad[int(bad[0] == 15)] ^= 1
        j, = md.disasm(bytes(bad), a)
        require((j.mnemonic, destination(j)) != expected, "predicate mutation")
    vectors = {}
    for va, iterator, stride in [(BY_ADDRESS, 0x23863D0, 32), (BY_INDEX, 0x2388170, 16)]:
        code = node.instructions(va)
        edges = [i for i in code if i.mnemonic == "call" and destination(i) == iterator]
        require(len(edges) == 2, "tree next")
        require(any(i.op_str == f"rdx, [rax + {stride:#x}]" for i in code), "stride")
        require(sum(i.mnemonic == "divsd" for i in code) == 2, "first and later conversions")
        require(sum("rip" in i.op_str and destination(i) == SCALE for i in code) == 1, "scale")
        vectors[hex(va)] = dict(iterator=node.frame(iterator), stride=stride,
                                 calls=[hex(i.address) for i in edges])
    selected = set(calls) | set(operands) | set(decisions)
    return dict(slots={hex(k): v for k, v in slots.items()}, vectors=vectors,
                branches_rejected=list(map(hex, decisions)),
                instructions=[[hex(a), ins[a].bytes.hex(), ins[a].mnemonic, ins[a].op_str]
                              for a in sorted(selected)])


def object_body(elf, sym):
    sec = elf.get_section(sym["st_shndx"])
    raw = sec.data()
    require(sym["st_value"] == 0 and len(raw) == sym["st_size"], "symbol extent")
    fields = list(relocs(elf, sec.name)) if elf.get_section_by_name(".rela"+sec.name) else []
    frame = elf.get_section_by_name(".eh_frame").data()
    refs = list(relocs(elf, ".eh_frame"))
    pc, = [off for off, kind, name, a in refs if (kind, name, a) == (2, sec.name, 0)]
    end = pc - 4 + struct.unpack_from("<I", frame, pc-8)[0]
    length, aug = struct.unpack_from("<IB", frame, pc+4)
    require(length == len(raw) and aug in (0, 4), "object FDE")
    lsda = b""
    if aug:
        name = sec.name.replace(".text.", ".gcc_except_table.")
        require((pc+9, 2, name, 0) in refs, "object LSDA")
        lsda = elf.get_section_by_name(name).data()
    return raw, fields, frame[pc+9+aug:end], lsda


def datum(elf, label, n):
    section = elf.get_section_by_name(label)
    if section:
        return section.data()
    s, = elf.get_section_by_name(".symtab").get_symbol_by_name(label)
    off = s["st_value"]
    return elf.get_section(s["st_shndx"]).data()[off:off+n]


def place_addresses(node, elf, raw, refs, target):
    """Diagnostic placement only. A same-size body can still disagree."""
    bindings = {k: v for k, v in prior["BIND"].items()
                if k in ("_rjem_malloc", "do_reserve_and_handle", ".data.rel.ro.",
                         "unwrap_failed", "handle_error", "_Unwind_Resume")}
    bindings.update({"9tree_next": (4, 0x23863D0), "_rjem_sdallocx": (9, 0x64DF4A0),
                     ".rodata.": (2, SCALE), ".LCPI0_0": (2, 0x451210), ".LCPI0_1": (2, 0x450170)})
    code = bytearray(raw)
    placements = {}
    for off, kind, label, a in refs:
        (typ, dest), = [spec for k, spec in bindings.items() if k in label]
        require(kind == typ and a == -4 and raw[off:off+4] == bytes(4), "collector field")
        if dest in (SCALE, 0x451210, 0x450170):
            n = 2048 if dest == SCALE else 16
            require(datum(elf, label, n) == node.read(dest, n, ".rodata"), "scale input")
        struct.pack_into("<i", code, off, dest + a - BY_ADDRESS - off)
        placements[hex(off)] = hex(dest)
    require(len(placements) == 17 and len(set(placements.values())) == len(bindings), "coverage")
    diffs = [i for i, (x, y) in enumerate(zip(code, target, strict=True)) if x != y]
    require(diffs, "review collector")
    print("address collector after placement", len(raw)-len(diffs), "last difference", hex(BY_ADDRESS+diffs[-1]))
    return dict(placements=placements, placed=code.hex(), placed_equal=len(raw)-len(diffs),
                differences=diffs)


def compare(node, build):
    rows, names = {}, {}
    for p in sorted((build/"release/deps").glob("spot_collect-*.spot_collect.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            name, n = sym.name, sym["st_size"]
            if not n or sym["st_info"]["type"] != "STT_FUNC":
                continue
            if name == "produce":
                va = ROW
            elif "binary_search_by" in name and n in (311, 459):
                va = OUTER if n == 311 else INNER
            elif "spec_from_iter_nested" in name and n in (1066, 1000):
                va = BY_ADDRESS if n == 1066 else BY_INDEX
            else:
                continue
            require(va not in rows, "duplicate")
            rows[va] = (elf, *object_body(elf, sym))
            names[va] = name
    require(set(rows) == {ROW, OUTER, INNER, BY_ADDRESS, BY_INDEX}, "missing body")
    elf, _, fields, _, _ = rows[ROW]
    edges = [name for _, kind, name, _ in fields if kind == 4 and name in names.values()]
    require(edges == [names[v] for v in (OUTER, INNER, BY_ADDRESS, BY_INDEX)], "compiler calls")
    require({"amount", "label", "memcmp"} <= {r[2] for r in fields}, "external edges")
    constants = {}
    for off, dest, n in [(0x1A4, KEY, 20), (0x271, KEY, 20), (0xB60, SCALE, 2048),
                         (0xC4C, SCALE, 2048), (0xDFB, 0x459510, 8)]:
        label, = [s for o, k, s, a in fields if (o, k, a) == (off, 2, -4)]
        data = datum(elf, label, n)
        require(data == node.read(dest, n, ".rodata"), "constant " + label)
        require(data != node.read(dest+1, n, ".rodata"), "shifted constant")
        constants[hex(off)] = [label, hex(dest), n, sha(data)]
    result = {}
    for va in sorted(rows):
        elf, raw, refs, cfi, lsda = rows[va]
        target = node.code(va)
        sites, native = node.sites(va)
        record = dict(symbol=names[va], target_frame=node.frame(va), compiler=raw.hex(),
                      target=target.hex(), target_sha256=sha(target), relocations=refs,
                      cfi=cfi.hex(), target_cfi=node.cfi(va).hex(), lsda=lsda.hex(),
                      target_lsda=native, sites=sites, status="extent mismatch")
        if va in (INNER, OUTER):
            require(len(refs) == (5 if va == INNER else 0), "search reference count")
            placed = bytearray(raw)
            for off, kind, name, addend in refs:
                require((kind, name, addend) == (9, "memcmp", -4), "search binding")
                require(raw[off:off+4] == bytes(4), "field")
                struct.pack_into("<i", placed, off, CMP + addend - va - off)
            require(placed == target and target != node.read(va+1, len(raw), ".text"), "search")
            require(not lsda and not native and cfi == node.cfi(va),
                    "search unwind")
            for off, *_ in refs:
                bad = placed.copy()
                bad[off] ^= 1
                require(bad != target, "mutated memcmp")
            record.update(status="placed" if refs else "raw", placed=placed.hex(),
                          raw_equal=sum(a == b for a, b in zip(raw, target)), placed_equal=len(target))
        elif va == BY_ADDRESS:
            require(len(raw) == len(target) and raw != target, "address collector")
            require(cfi == node.cfi(va) and lsda.startswith(bytes.fromhex(native)), "vector unwind")
            record.update(place_addresses(node, elf, raw, refs, target))
            record.update(status="unmatched", raw_equal=sum(a == b for a, b in zip(raw, target)))
        else:
            require(len(raw) != len(target), "review changed extents")
        print(hex(va), len(raw), len(target), record["status"], record.get("raw_equal", "-"),
              "relocations", len(refs), "CFI", len(cfi), len(node.cfi(va)), "sites", len(sites))
        result[hex(va)] = record
    return dict(constants=constants, bodies=result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = q["Image"](q["NODE"])
    paths = [HERE/"src/lib.rs", HERE/"Cargo.toml", HERE/"Cargo.lock", HERE/"compare.py",
             BASE, prior["READER"]]
    record = dict(target=q["SHA"], inputs={str(p.resolve().relative_to(Path.cwd())): sha(p.read_bytes())
                                          for p in paths}, observations=observe(image),
                  **compare(image, args.build))
    serialized = json.dumps(record, indent=2)+"\n"
    path = HERE/"comparison.json"
    if args.write:
        path.write_text(serialized, encoding="utf-8")
    else:
        require(serialized == path.read_text(encoding="utf-8"), "comparison drift")

"""Place the unlinked Rust totals fold using other #115 callers. MIT."""
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as v
from verify import require

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(code, va):
    ins = list(md.disasm(code, va))
    require(sum(i.size for i in ins) == len(code), "decode extent")
    return {i.address: i for i in ins}


def witness(i):
    op = i.operands[-1]
    if i.mnemonic == "call" and op.type == X86_OP_IMM:
        return 4, op.imm
    require(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP, "RIP operand")
    require(i.mnemonic in ("lea", "call"), "unexpected witness")
    return (2 if i.mnemonic == "lea" else 9), i.address + i.size + op.mem.disp


def run(a, b):
    sites = [0x3bebed5, 0x3beb901, 0x3bebfb2, 0x3bebfbc,
             0x3bf4f0d, 0x3bf4f14, 0x3bf4f0d, 0x3bf4f14,
             0x3bec029, 0x3bec033, 0x3bec0e2, 0x3bec0ec]
    compare_window(a, b, v.WINDOWS[2], sites, ("totals", 0x3beb980, 0x3bebd62))


def compare_window(a, b, window, sites, scope):
    require(a.resolve() != b.resolve(), "distinct builds")
    name, start, end, callers, table = window
    require((name, start, end) == scope, "scope")
    image = (v.ROOT / v.NODE).read_bytes()
    require(v.digest(image) == v.SHA, "artifact")
    sections = {s["name"]: s for s in v.sections(image)}
    dyn = {p: val for p, k, val in v.relocations(v.section(image, sections[".rela.dyn"])) if k == 8}
    fdes = v.eh_frame_records(image)[1]
    bounds = {r["start"]: r["end"] for r in fdes}
    require(bounds[start] == end, "target FDE")

    def read(va, n, section=".text"):
        s = sections[section]
        pos = va - s["address"]
        require(0 <= pos <= s["size"] - n, "section")
        off = s["offset"] + pos
        return image[off:off+n]

    prior = json.loads((here.parent / "records.json").read_text())
    for p, sha in prior["sources"].items():
        require(v.digest((v.ROOT / p).read_bytes()) == sha, p)
    code, fields = v.functions(a)[name]
    require((code, fields) == v.functions(b)[name], "build drift")
    record, = [r for r in prior["records"] if r["start"] == start]
    require(v.digest(code) == record["source_body_sha256"], "compiler drift")
    placed = bytearray(code)
    rows = []
    decoded = {}
    for field, spec, site in zip(fields, table, sites, strict=True):
        off, kind, add, symbol = field
        require(field[:3] == spec[:3] and code[off:off+4] == bytes(4), "RELA")
        part = spec[3]
        require(symbol.startswith(part) if isinstance(part, bytes) else part in symbol, "symbol")
        lo, = [lo for lo, hi in bounds.items() if lo <= site < hi]
        hi = bounds[lo]
        require(hi <= start or lo >= end, "witness overlaps")
        if lo not in decoded:
            decoded[lo] = decode(read(lo, hi-lo), lo)
        ins = decoded[lo][site]
        typ, dest = witness(ins)
        require(typ == kind and dest == spec[4], "witness disagreement")
        if kind == 9:
            require(dyn[dest] == v.SLOTS[dest] and dyn[dest] in bounds, "callee")
        if kind == 2 and dest in v.CONSTANTS:
            value = v.CONSTANTS[dest]
            require(read(dest, len(value), ".rodata") == value, "literal")
        elif kind == 2 and dest == v.ERROR_VTABLE:
            require(read(dest, 24, ".data.rel.ro") == v.ERROR_HEAD, "vtable header")
            require(dyn[dest+24] in bounds, "debug method")
        elif kind == 2:
            n, line, col = struct.unpack("<QII", read(dest+8, 16, ".data.rel.ro"))
            path = read(dyn[dest], n, ".rodata").decode()
            require((path, line, col) == v.LOCATIONS[dest], "Location")
        if kind == 4 and dest == v.NEXT:
            require(bounds[dest] == v.NEXT_END, "step")
        struct.pack_into("<i", placed, off, dest + add - (start + off))
        rows.append(dict(offset=off, kind=kind, addend=add, witness=hex(site),
                         fde=[hex(lo), hex(hi)], raw=ins.bytes.hex(), address=hex(dest),
                         slot_target=hex(dyn[dest]) if kind == 9 else None,
                         location=v.LOCATIONS.get(dest), symbol=str(part)))
    for site in callers:
        i = next(md.disasm(read(site, 6), site))
        k, d = witness(i)
        require((dyn[d] if k == 9 else d) == start, "incoming edge")
    target = read(start, end-start)
    require(placed == target, "raw mismatch")
    ins = decode(target, start)
    edges = [(hex(i.address), hex(i.operands[0].imm)) for i in ins.values()
             if i.mnemonic.startswith("j") and i.operands[0].type == X86_OP_IMM]
    require(all(int(dst, 16) in ins for _, dst in edges), "branch boundary")
    for off in range(len(code)):
        require(v.flip(placed, off) != target, "corruption")
    for row in rows:
        off = row["offset"]
        corrupt = placed.copy()
        struct.pack_into("<i", corrupt, off, int(row["address"], 16) + 8 - 4 - start - off)
        require(corrupt != target, "wrong binding")
    result = dict(artifact=v.SHA, va=[hex(start), hex(end)], capstone=cs.__version__,
                  callers=list(map(hex, callers)), instructions=len(ins), edges=edges, bindings=rows,
                  unplaced=code.hex(), placed=placed.hex(), target=target.hex(),
                  before=sum(x == y for x, y in zip(code, target)), after=len(target),
                  rejected_byte_flips=len(code), rejected_shifted_bindings=len(rows))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    run(*map(Path, sys.argv[1:]))

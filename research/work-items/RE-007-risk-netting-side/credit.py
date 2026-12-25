"""RE-007 #3916. Place both transition panic paths with the 783-byte caller."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile

import legs
import placed
from placed import A, CSE, P, d, decode, elf, events, joined, link, need, reader, uw
from share import FIELDS

MOVE = joined.MOVE
BRANCHES = [0x30, 0xe7, 0x1b1, 0x1d4, 0x255, 0x265, 0x271, 0x27a, 0x39f, 0x3af,
            0x3c5, 0x3dc, 0x3e8, 0x48e, 0x49e, 0x4bd, 0x4c9, 0x4d9, 0x4e9,
            0x4fe, 0x50a, 0x52d]


def source(root):
    src = events.source(root)
    math = root/"math.rs"
    text = math.read_text()
    need(text.count("balance(cash, share)") == 1, "single close addition")
    text = text.replace("balance(cash, share)", "pay_share(cash, share)")
    math.write_text(text + "\n" + (P/"share_credit.rs").read_text())
    return src


def check_fields(t, row, raw, dyn):
    _, body, fields, _, data = row
    x, y = decode(body), decode(raw)
    legs.block(x, 0x25f, 0x271, "mov r14, r8", "add r14, rbp", "jo 0xa9e",
               "mov r8, r14", "sub r8, r15")
    legs.block(y, 0x25e, 0x270, "mov r14, r8", "add r14, rbp", "jo 0xa92",
               "mov r8, r14", "sub r8, r10")
    legs.block(y, 0xa92, 0xaa6, "sar r14, 0x3f", "movabs r10, 0x8000000000000000",
               "xor r10, r14", "add r8, rbp")
    legs.block(y, 0xaad, 0xab1, "cmovo r8, r10")
    legs.block(y, 0xac4, 0xac7, "mov r12, r8")
    legs.block(y, 0xaea, 0xaed, "mov r8, r12")
    legs.block(y, 0xafb, 0xb07, "mov r14, r12", "sub r8, r10", "jno 0x276")
    legs.block(x, 0x134, 0x13e, "movabs r13, 0x7fffffffffffffff")
    legs.block(x, 0xab8, 0xabd, "mov qword ptr [rsp + 0x38], r8")
    legs.block(x, 0xae7, 0xb01, "lea r14, [r13 + 1]", "cmp qword ptr [rsp + 0x38], 0",
               "cmovns r14, r13", "mov r8, r14", "sub r8, r15", "jno 0x277")
    obj = ELFFile(BytesIO(data))
    refs = {r["offset"]: r for r in fields}
    used = legs.panics(row, raw, t, dyn, share_credit=True)
    need(len(used) == 8 and dyn[events.SLOT] == events.EVENT, "panic fields and recorder")
    for pc, (_, target, loc) in zip(BRANCHES, events.EDGES[MOVE], strict=True):
        branch = {0x1b1: "jne", 0x1d4: "jno", 0x27a: "jno"}.get(pc, "jo")
        lea, call = events.edge(x, pc, branch)
        load, native = events.edge(y, target, branch)
        need(MOVE+load.address+7+load.disp == loc and
             MOVE+native.address+6+native.disp == events.SLOT, "target report")
        site, fn = refs[lea.address+3], refs[call.address+2]
        for i, r, kind in [(lea, site, 2), (call, fn, 9)]:
            need((r["kind"], r["width"], r["addend"], i.disp) == (kind, 4, -4, 0), "RELA")
            used.add(r["offset"])
        need("14overflow_event14overflow_event" in fn["symbol"], "recorder")
        sec = obj.get_section_by_name(site["symbol"])
        size, line, col = struct.unpack("<QII", sec.data()[8:])
        reloc, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
        sym = obj.get_section_by_name(".symtab").get_symbol(reloc["r_info_sym"])
        start = sym["st_value"]+reloc["r_addend"]
        path = obj.get_section(sym["st_shndx"]).data()[start:start+size]
        need((reloc["r_offset"], reloc["r_info_type"]) == (0, 1) and
             len(path) == size and path.endswith(b"/side.rs"), "Location ABS64")
        suffix, target_line, expected = events.LOC[loc]
        need((line, col) == (expected, 5), "source site")
        n, l, c = struct.unpack("<QII", elf.rodata(t, loc+8, 16))
        need(elf.rodata(t, dyn[loc], n) == ("l1/src/qtys/"+suffix).encode() and
             (l, c) == (target_line, 1), "target site")
        print("report", hex(pc), hex(call.address), hex(MOVE+target), hex(MOVE+native.address),
              hex(loc), line, "target", target_line)
    for p, (_, va, dst, size) in zip((0x104, 0x10c, 0x15c, 0x16e, 0x22c, 0x23d), FIELDS, strict=True):
        r, i = refs[p], y[va-MOVE]
        need((r["kind"], r["width"], r["addend"]) == (2, 4, -4) and
             body[p:p+4] == bytes(4) and va+i.size+i.disp == dst, "constant field")
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(r["symbol"])
        off = sym["st_value"]
        payload = obj.get_section(sym["st_shndx"]).data()[off:off+size]
        need(payload == elf.rodata(t, dst, size), "constant bytes")
        print("constant", hex(p), hex(va), hex(dst), payload.hex())
        used.add(p)
    need(len(fields) == len(used) == 58 and used == refs.keys(), "all fields")
    stores = []
    for ops, a, b, fee, close in [(x, 0x47b, 0x57b, 0x581, 0xcc3),
                                 (y, 0x46b, 0x51c, 0x522, 0xcd0)]:
        for pc, dest in [(a, fee), (0xae, close)]:
            need(ops[pc].mnemonic == "js" and ops[pc].operands[0].imm == dest, "panic branch")
        need(ops[b].mnemonic == "jns" and b+ops[b].size == fee and
             ops[b].operands[0].imm == a+ops[a].size, "narrow division")
        need(ops[10].op_str == "rsp, 0x48", "frame allocation")
        spills = [(hex(pc), i.op_str) for pc, i in ops.items() if "[rsp + 0x10]" in i.op_str]
        need(len(spills) == 16 and [s for _, s in spills].count("qword ptr [rsp + 0x10], r9") == 7,
             "floor saves")
        stores.append([s for _, s in spills])
        print("spills", spills)
    need(stores[0] == stores[1], "same ordered stack references")
    for at in (0x522, 0xcd0):
        for j in range(37):
            bad = bytearray(raw)
            bad[at+j] ^= 1
            try:
                with redirect_stdout(StringIO()):
                    legs.panics(row, bad, t, dyn, share_credit=True)
            except ValueError:
                continue
            raise ValueError(("accepted corruption", at, j))
    print("74 panic byte edits rejected")


def build(root, args, t, node, raw, dyn):
    result = d.build(root, args, [CSE], mark_weight=placed.WEIGHT, source=source)
    archive = root/"libside.a"
    rows, _ = reader.bind_archive(archive)
    need(result == rows[A][1:4] and result[0] == (P/"qualified.bin").read_bytes(), "caller")
    need(result[1][5]["symbol"] == rows[MOVE][0], "call at 0x469bab2")
    with redirect_stdout(StringIO()):
        placed.compare(t, node, *result)
        joined.compare(t, node, rows[A][-1], {a: rows[a][:3] for a in (joined.OUT, joined.IO, joined.INNER)})
    row = rows[MOVE]
    _, body, fields, frame, _ = row
    native = node.frame(MOVE)
    need((len(body), len(raw), len(decode(body)), len(decode(raw))) == (3304, 3317, 804, 804), "extent")
    need({k for k in frame if k != "start" and frame[k] != native[k]} == {"range", "cfa"}, "frame")
    print("caller", elf.sha(result[0]), "release", elf.sha(rows[joined.OUT][1]))
    print("FDE", hex(native["fde"]), hex(MOVE), hex(MOVE+len(raw)), "CIE", frame["cie"].hex())
    for label, code, f in [("object", body, frame), ("target", raw, native)]:
        print(label, len(code), elf.sha(code), "CFA", f["cfa"].hex(), "LSDA", f["lsda"])
        print(label, code.hex())
    check_fields(t, row, raw, dyn)
    legs.formatter(archive, row, t, dyn, share_credit=True)
    return result, row[:4]


def main():
    t, node = elf.Target(), uw.load_target()
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    raw = t.read(MOVE, t.fde_extent(MOVE))
    print("RE-007 #3916 #115", elf.TARGET_SHA256, hex(MOVE))
    print(*link.LIB, "-Cllvm-args=-likely-branch-weight=4", "--remap-path-prefix=<dir>=netting")
    print(*link.SIDE, CSE)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        one = build(Path(tmp)/"first", args, t, node, raw, dyn)
        with redirect_stdout(StringIO()):
            two = build(Path(tmp)/"repeat", args, t, node, raw, dyn)
        need(one == two, "two archives")
    print("two builds, 58 fields, unmatched transition")


if __name__ == "__main__":
    main()

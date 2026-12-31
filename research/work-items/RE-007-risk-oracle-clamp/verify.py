"""Static oracle mark clamp comparison against Linux x86-64 node #115."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

base = runpy.run_path("research/work-items/RE-007-risk-spot-debit/compare.py")
elf, uw, need, frame, read_build, decode = (base[k] for k in
    ("elf", "uw", "need", "frame", "read_build", "decode"))
HERE = Path(__file__).resolve().parent
VA, END = 0x38ba5d0, 0x38bb164
REFS = [
    (0x1d0, "call", 0x3905a40),
    (0x305, "call", 0x45547e0),
    (0x410, "call", 0x45547e0),
    (0x463, "minsd", 0x459788),
    (0x470, "unpcklps", 0x451210),
    (0x477, "subpd", 0x450170),
    (0x48b, "movsd", 0x4592b0),
    (0x4a4, "call", 0x64e1890),
    (0x4d7, "ucomisd", 0x459090),
    (0x4e5, "movsd", 0x459090),
    (0x4fd, "subsd", 0x459360),
    (0x51d, "ucomisd", 0x458d58),
    (0x536, "addsd", 0x4592b0),
    (0x547, "call", 0x64e1890),
    (0x576, "ucomisd", 0x459090),
    (0x584, "movsd", 0x459090),
    (0x59c, "subsd", 0x459360),
    (0x5c0, "ucomisd", 0x458d58),
    (0x62b, "call", 0x3cc68e0),
    (0x66d, "punpckldq", 0x451210),
    (0x675, "subpd", 0x450170),
    (0x6b2, "call", 0x3ce7650),
    (0x6ec, "call", 0x3cc83c0),
    (0x6f9, "call", 0x3f15c10),
    (0x736, "call", 0x64e0fc0),
    (0x76c, "divsd", 0x458d50),
    (0x780, "ucomisd", 0x459010),
    (0x851, "movsd", 0x451210),
    (0x859, "movapd", 0x450170),
    (0x861, "lea", 0x7bb520),
    (0x940, "lea", 0x7bb520),
    (0x987, "mov", 0x64e8090),
    (0x9a6, "mov", 0x64e5a68),
    (0x9f2, "lea", 0x39158e0),
    (0xa09, "lea", 0x43f2dc),
    (0xa18, "call", 0x64df6e8),
    (0xa32, "call", 0x64e0c10),
    (0xab0, "lea", 0x64768a8),
    (0xab7, "call", 0x64df830),
    (0xae7, "call", 0x64df4a0),
    (0xb06, "call", 0x3905a40),
    (0xb1d, "lea", 0x646e410),
    (0xb29, "call", 0x64e4ea8),
    (0xb41, "lea", 0x6478258),
    (0xb48, "call", 0x64df848),
    (0xb6a, "call", 0x64df4a0),
    (0xb81, "call", 0x38ede80),
    (0xb89, "call", 0x63f0a50),
    (0xb8e, "call", 0x64df4c0),
]
SLOTS = {0x64e1890: 0x63efe40, 0x64e0fc0: 0x162a290, 0x64e4ea8: 0x4524e40,
         0x64df6e8: 0x141e3a0, 0x64df830: 0x1680c10, 0x64df848: 0x1681e40,
         0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e0c10: 0x5c8b150,
         0x64e8090: 0x46f3b70, 0x64e5a68: 0x44e5c20, 0x64e80a0: VA,
         0x646e410: 0x448ed3, 0x64768a8: 0x437df7, 0x6478258: 0x437df7}
CHECKS = {
    0x1a6: "cmp rsi, 2", 0x250: "mov word ptr [rsp + 0x78], 0x101",
    0x312: "je 0x6a0", 0x32f: "imul rax, r13, 0x2710", 0x341: "jae 0x120",
    0x459: "mov r15, qword ptr [rax + 0x20]", 0x46b: "movsd xmm0, qword ptr [rax + 0x40]",
    0x493: "subsd xmm0, xmm1", 0x4d5: "jg 0x4ed", 0x574: "jg 0x58c",
    0x5d7: "adc rax, 0", 0x5de: "cmovbe rbx, r15", 0x5e6: "adc rbx, 0",
    0x5ed: "cmovae rbx, rax", 0x5f6: "je 0x6a0", 0x669: "cmovb rbx, r15",
    0x68e: "jne 0x5fc", 0x639: "movzx eax, byte ptr [rax + 0x21]",
    0x644: "movzx r15d, byte ptr [rcx + 0x8a]", 0x705: "cmp dword ptr [r12 + 8], 0",
    0x752: "lea esi, [rdx - 0x3b9aca00]", 0x794: "cmp byte ptr [rsp + 0x38], 2",
    0x7a4: "jbe 0x111", 0x7aa: "cmp rbp, 0x7d", 0x7b4: "cmp rbp, 0x87",
    0x7d6: "je 0x120", 0x7dc: "movabs rax, 0x9184e72a000", 0x7eb: "setg dil",
    0x7ef: "cmp rbp, 0x270f", 0x801: "cmp rbp, 0x5f45a5f", 0x80a: "lea eax, [rbp + 0x186a0]",
    0x848: "movzx eax, byte ptr [rax + rsi + 0x1d]", 0x868: "jae 0xb41",
    0xa38: "xor r14b, 1", 0xa8b: "mov qword ptr [rdx + 0x20], rbx",
    0xa97: "mov qword ptr [rdx + 0x30], rax", 0xa9e: "mov dword ptr [rdx + 0x38], eax",
    0xb1b: "je 0xb2f", 0xb24: "mov edi, 8",
}


def route(blob):
    ops, jumps = decode(blob)
    need(len(blob) == END-VA and len(ops) == 599, "extent")
    refs = []
    by_pc = {}
    for op in ops:
        by_pc[op.address] = op.mnemonic + " " + op.op_str
        if "rip" in op.op_str:
            dst = VA + op.address + op.size + op.disp
        elif op.mnemonic == "call":
            dst = VA + op.operands[0].imm
        else:
            continue
        refs.append((op.address, op.mnemonic, dst))
    need(refs == REFS, "reference")
    for pc, text in CHECKS.items():
        need(by_pc.get(pc) == text, hex(pc))
    return ops, jumps


def constants(path, rel, read):
    table = [(0x451210, 16), (0x450170, 16), (0x459788, 8), (0x4592b0, 8),
             (0x459090, 8), (0x459360, 8), (0x458d58, 8), (0x458d50, 8), (0x459010, 8)]
    fmt = (b"\x19Mark price clamped asset=\xc0\x0c mark_price=\xc0\x14 clamped_mark_price=\xc0"
           b"\x15 external_perp_price=\xc0\x10 max_mark_price=\xc0\x00")
    need(read(0x43f2dc, len(fmt)) == fmt, "format bytes")
    need(read(0x7bb520, 56) == struct.pack("<7d", *(10.0**i for i in range(7))), "scales")
    with path.open("rb") as h:
        obj = ELFFile(h)
        tab = obj.get_section_by_name(".symtab")
        for idx, field in enumerate(rel):
            name = field["symbol"]
            if name.startswith(".LCPI"):
                addr, n = table[int(name.split("_")[-1])]
            elif idx == 30:
                addr, n = 0x7bb520, 56
            elif idx == 34:
                addr, n = 0x43f2dc, len(fmt)
            else:
                continue
            syms = tab.get_symbol_by_name(name)
            if syms:
                sym, = syms
                raw = obj.get_section(sym["st_shndx"]).data()[sym["st_value"]:]
            else:
                raw = obj.get_section_by_name(name).data()
            need(raw[:n] == read(addr, n), "object constant")
            print("constant", idx, hex(addr), n, raw[:n].hex())


def main(root, write):
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256, sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    read = lambda a, n: elf.rodata(t, a, n)
    sec = t.secs[".rela.dyn"]
    slots = {a: b for a, k, b in struct.iter_unpack("<QQq", read(sec["addr"], sec["size"])) if k == 8}
    for addr, dst in SLOTS.items():
        need(slots[addr] == dst, "RELATIVE")
        print("RELATIVE", hex(addr), hex(dst))
    for addr, text, line, col in [(0x646e410, b"l1/src/clearinghouse/oracle/oracle.rs", 272, 55),
                                  (0x64768a8, b"l1/src/perp_meta.rs", 163, 38),
                                  (0x6478258, b"l1/src/perp_meta.rs", 287, 28)]:
        need(read(addr+8, 16) == struct.pack("<QII", len(text), line, col)
             and read(slots[addr], len(text)) == text, "location")
        print("Location", hex(addr), text, line, col)
    for start, end, site in [(0x2d193f0, 0x2d1a310, 0x2d1a109), (0x5180e40, 0x5181d9f, 0x5181b98)]:
        need(start+t.fde_extent(start) == end, "caller extent")
        callers = list(base["MD"].disasm(t.read(start, end-start), start))
        call, = [i for i in callers if i.address == site]
        need(call.bytes[:2] == b"\xff\x15" and site+6+call.disp == 0x64e80a0, "caller")
        print("caller", hex(start), hex(end), hex(site), t.read(site-32, 38).hex())
    rounding = t.read(0x63efe40, t.fde_extent(0x63efe40))
    need(len(rounding) == 113 and read(0x4559c0, 8) == struct.pack("<Q", 1 << 63)
         and read(0x450e60, 8) == struct.pack("<Q", 0x3fdfffffffffffff), "round helper")
    print("round helper", rounding.hex())
    raw = t.read(VA, t.fde_extent(VA))
    ops, jumps = route(raw)
    for pc, _, dst in REFS:
        print("operand", hex(VA+pc), hex(dst), hex(slots.get(dst, 0)))
    for pc in [x[0] for x in REFS] + list(CHECKS):
        op, = [i for i in ops if i.address == pc]
        bad = bytearray(raw)
        bad[pc+op.size-1] ^= 1
        try:
            route(bytes(bad))
        except ValueError:
            continue
        raise ValueError("accepted mutation " + hex(pc))
    print("rejected", len(REFS), "reference and", len(CHECKS), "route changes")
    a, b = [read_build(root/name, "batch") for name in ("a", "b")]
    body, rel, path = a["batch"]
    need((body, rel) == b["batch"][:2] and len(body) == 2915 and len(rel) == 49, "repeat")
    src, branches = decode(body)
    need(len(src) == 583, "source")
    for field in rel:
        off = field["offset"]
        need(body[off:off+4] == bytes(4) and field["kind"] in (2, 4, 9)
             and field["addend"] == -4, "RELA")
    constants(path, rel, read)
    names = [r["symbol"].removeprefix(".text.") for r in rel]
    need(names[2] == names[3] and names[1] == names[38] and names[8] == names[14] == "round"
         and names[0] == names[22] == "clear" and names[19] == "lookup" and
         names[23:26] == ["entry", "ensure", "elapsed"] and names[40] == "alert", "roles")
    for label, data, instructions, edges in [("target", raw, ops, jumps), ("object", body, src, branches)]:
        print(label, len(data), elf.sha(data), len(instructions), "branches", len(edges))
        for op in instructions:
            print(hex(op.address), op.bytes.hex(), (op.mnemonic+" "+op.op_str).rstrip())
    obj, dst = frame(path, "batch"), node.frame(VA)
    need(obj == frame(b["batch"][2], "batch") and obj["range"] != dst["range"], "unwind")
    for k in ("range", "cie", "cfa", "personality", "lsda", "sites"):
        print(k, "equal", obj[k] == dst[k], "object", obj[k], "target", dst[k])
    helpers = []
    for idx, addr, equal in [(1, 0x3905a40, 141), (2, 0x45547e0, 289),
                              (33, 0x39158e0, 310), (46, 0x38ede80, 83)]:
        sym = names[idx]
        code, fields, _ = a[sym]
        captured = t.read(addr, t.fde_extent(addr))
        need((code, fields) == b[sym][:2] and len(code) == len(captured), "helper size")
        stats = elf.bp.compare(code, captured, elf.strip(fields))
        need(stats["raw_equal_bytes"] == equal and stats["relocation_qualified"] == (idx != 1), "helper")
        print("helper", hex(addr), equal, len(code), "outside", len(stats["non_relocation_difference_offsets"]))
        print("source", code.hex())
        print("target", captured.hex())
        helpers.append(dict(start=addr, symbol=sym, source_body_sha256=elf.sha(code),
                            target_body_sha256=elf.sha(captured), fields=elf.resolve(fields, captured, addr)
                            if idx != 1 else fields, **stats))
    record = dict(target_sha256=elf.TARGET_SHA256, start=VA, end=END, target_body_sha256=elf.sha(raw),
                  source_length=len(body), source_body_sha256=elf.sha(body), status="extent-mismatch",
                  target_references=REFS, object_relocations=rel, source_branches=branches,
                  target_branches=jumps, helpers=helpers)
    for name, blob in [("batch.bin", body), ("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(blob)
        need((HERE/name).read_bytes() == blob, name)
        print(name, elf.sha(blob))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])

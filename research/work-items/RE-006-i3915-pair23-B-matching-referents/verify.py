# SPDX-License-Identifier: MIT
"""Issue 3915. Compare three #115 perp maker paths and their exceptional edges statically."""
import csv
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_R15
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path.cwd() / "tools"))
import foundation_lsda_call_site as lsda

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAKERS = (0x5911dd0, 0x5912740, 0x23f5460)
PAIRS = {0x5911dd0: 0x5912740, 0x50bdcd0: 0x50be0f0, 0x57ccb40: 0x57ccf00}
# Exact first-image instruction VAs and operands. Never mask every memory offset.
FIELDS = {0x5911e08: 0x7d0, 0x5911e2c: 0x7c8, 0x5912026: 0xb9a,
          0x591202d: 0x7d8, 0x5912166: 0x7d8, 0x57cccae: 0x7d0, 0x57cccc2: 0x7c8}
CALLERS = {
    0x5901dd0: (0x5911dd0, [0x5902f5b, 0x590306b]),
    0x5909b30: (0x5912740, [0x590acbb, 0x590adcb]),
    0x23ebea0: (0x23f5460, [0x23ecf75, 0x23ed07b]),
    0x2bb33a0: (0x2360700, [0x2bb355a]),
    0x547ddf0: (0x5b840b0, [0x547dfaa]),
    0x547e210: (0x5b840b0, [0x547e3ca]),
}
# Distinct starts on the issue's matching checklist before its reassignment list.
STARTS = [int(v, 16) for v in """
5901dd0 5911dd0 5912740 23f5460 58e1400 58e1f40 58e2a80 58e36c0 5905cf0
590da50 5909b30 23ebea0 23f0a80 58e74c0 58e8970 23d4790 23d76c0 23ce3e0
23d0600 58fc770 5900070 23ea310 58fabd0 58fe4d0 23e88a0 58ef750 58f1c20
23e0ef0 555d440 555f0d0 2c26ca0 518f240 2360700 2415580 2c3cf30 5598040
559cd60 2c3cb80 559c760 559d110 2c6b3b0 55f8b70 55f9290 46a6370 2bee760
""".split()]
FOCUS = set(PAIRS) | set(PAIRS.values()) | set(MAKERS) | {0x2360700, 0x5b840b0, 0x22efec0}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def field(s, pos):
    return struct.unpack_from("<I", s, pos)[0]


class Image:
    def __init__(self, stream):
        self.raw = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        check(digest(self.raw) == SHA, "wrong #115 input")
        elf = ELFFile(stream)
        self.sections = {s.name: s for s in elf.iter_sections()}
        self.eh = self.sections[".eh_frame"].data()
        self.gcc = self.sections[".gcc_except_table"].data()
        self.ehbase = self.sections[".eh_frame"]["sh_addr"]
        self.gccbase = self.sections[".gcc_except_table"]["sh_addr"]
        symbols = self.sections[".dynsym"]
        self.reloc = {}
        for name in (".rela.dyn", ".rela.plt"):
            for va, info, addend in struct.iter_unpack("<QQq", self.sections[name].data()):
                kind, sym = info & 0xffffffff, info >> 32
                if kind in (6, 7, 8):
                    self.reloc[va] = (kind, addend if kind == 8 else symbols.get_symbol(sym).name)
        self.index = {}
        selected = set(STARTS) | FOCUS | set(CALLERS)
        with open("work/index/node-115-fde.tsv", newline="") as rows:
            for r in csv.DictReader(rows, delimiter="\t"):
                start = int(r["start_va"], 16)
                if start in selected:
                    check(start not in self.index, "duplicate FDE")
                    self.index[start] = tuple(int(r[x] or "0",16) for x in
                                              ("end_va", "fde_va", "cie_va", "lsda_va"))

    def read(self, section, va, size):
        sec = self.sections[section]
        off = va - sec["sh_addr"]
        check(0 <= off and off + size <= sec["sh_size"], f"{va:#x} outside {section}")
        off += sec["sh_offset"]
        return self.raw[off:off+size]

    def record(self, start):
        end, fde, cie, table = self.index[start]
        a, b = fde - self.ehbase, cie - self.ehbase
        e, c = a + 4 + field(self.eh, a), b + 4 + field(self.eh, b)
        check(a+4-field(self.eh, a+4) == b and field(self.eh, b+4) == 0, "bad CIE link")
        header = lsda.parse_cie(self.eh, b+8, self.ehbase, c)
        rec, pc = lsda.parse_fde(self.eh, a+8, header, self.ehbase, e)
        check((rec["entry"], rec["end"]) == (start, end), "wrong FDE range")
        check((rec["lsda"] or {"value":0})["value"] == table, "wrong LSDA address")
        data = self.read(".text", start, end-start)
        result = dict(start=hex(start), end=hex(end), size=len(data), sha256=digest(data),
                      fde=hex(fde), cie=hex(cie), lsda=hex(table) if table else None)
        if start in FOCUS:
            result["cfi"] = self.eh[pc:e].hex()
            result["exception"] = lsda.decode_lsda(self.gcc, table, self.gccbase) if table else None
        return result

    def target(self, ins):
        op = ins.operands[0]
        if op.type == X86_OP_IMM:
            va = op.imm
            plt = self.sections[".plt"]
            if plt["sh_addr"] <= va < plt["sh_addr"] + plt["sh_size"]:
                stub = next(MD.disasm(self.read(".plt", va, 16), va))
                check(stub.mnemonic == "jmp" and stub.operands[0].mem.base == X86_REG_RIP,
                      "unexpected PLT")
                slot = rip(stub)
                kind, symbol = self.reloc[slot]
                check(kind == 7, "expected JUMP_SLOT")
                return ["plt", hex(va), hex(slot), symbol]
            return ["direct", hex(va)]
        check(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP, "not a RIP call")
        return self.slot(rip(ins))

    def slot(self, address):
        kind, dest = self.reloc[address]
        if kind == 6:
            return ["glob_dat", hex(address), dest]
        check(kind == 8, "unsupported callback")
        return ["relative", hex(address), hex(dest)]


def rip(ins):
    return ins.address + ins.size + ins.disp


def decode(raw, start):
    rows = list(MD.disasm(raw, start))
    check(sum(i.size for i in rows) == len(raw), f"partial decode {start:#x}")
    return rows


def check_sites(insns, entry):
    bounds = {i.address - insns[0].address for i in insns} | {entry["size"]}
    sites = (entry["exception"] or {}).get("call_sites", [])
    for site in sites:
        lo, n = site["start_offset"], site["byte_length"]
        check(lo in bounds and lo+n in bounds and int(site["landing_pad"],16) in bounds-{entry["size"]},
              "LSDA site or landing pad not an instruction boundary")
    return sites


def calls(image, rows, entry):
    sites = check_sites(rows, entry)
    start = rows[0].address
    edges = []
    branch_targets = {i.operands[0].imm for i in rows if i.group(CS_GRP_JUMP)
                      and i.operands[0].type == X86_OP_IMM}
    pads = {start + int(s["landing_pad"],16) for s in sites}
    for idx, ins in enumerate(rows):
        if ins.mnemonic != "call":
            continue
        off = ins.address - start
        covers = [s["index"] for s in sites if s["start_offset"] <= off
                  and off + ins.size <= s["start_offset"] + s["byte_length"]]
        check(len(covers) <= 1, "overlapping exception sites")
        row = dict(va=hex(ins.address), raw=ins.bytes.hex(), site=covers[0] if covers else None)
        if ins.operands[0].type == X86_OP_REG:
            # Resolve only the three adjacent memcpy calls using the SysV callee-saved r15.
            if start in MAKERS[:2]:
                check(ins.operands[0].reg == X86_REG_R15, "unexpected maker register")
                load_idx = next(j for j in range(idx-1,-1,-1) if X86_REG_R15 in rows[j].regs_access()[1])
                load = rows[load_idx]
                check(load.mnemonic == "mov" and load.operands[1].type == X86_OP_MEM
                      and load.operands[1].mem.base == X86_REG_RIP, "bad r15 load")
                check(not any(x.address in branch_targets | pads or x.group(CS_GRP_JUMP)
                              for x in rows[load_idx+1:idx+1]), "alternate entry to r15 sequence")
                check(image.slot(rip(load)) == ["glob_dat", "0x64df508", "memcpy"], "bad cached callback")
                row["target"] = ["r15", hex(load.address)] + image.slot(rip(load))
            else:
                row["target"] = ["unresolved", ins.op_str]
        else:
            row["target"] = image.target(ins)
        edges.append(row)
    return edges


def compare(left, right, a, b):
    """Classify each differing instruction. Preserve branch destinations and every non-operand byte."""
    start, copy = left[0].address, right[0].address
    check(PAIRS[start] == copy and len(left) == len(right), "wrong aligned pair")
    check(a["cie"] == b["cie"] and a["cfi"] == b["cfi"] and a["exception"] == b["exception"],
          "unwind differs")
    proof = []
    for x, y in zip(left, right):
        check(x.size == y.size and x.address-start == y.address-copy, "changed boundary")
        if x.bytes == y.bytes:
            check(not any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in x.operands),
                  "identical encoding hides a moved RIP destination")
            if x.mnemonic == "call" and x.operands[0].type == X86_OP_IMM:
                check(PAIRS.get(x.operands[0].imm) == y.operands[0].imm, "unclassified callee shift")
            if x.group(CS_GRP_JUMP):
                check(x.operands[0].type == X86_OP_IMM
                      and 0 <= x.operands[0].imm-start < a["size"], "nonlocal jump")
            continue
        if x.address in FIELDS:
            op = "imm" if x.address == 0x5912166 else "disp"
            lo = getattr(x, op+"_offset")
            size = getattr(x, op+"_size")
            value = int.from_bytes(x.bytes[lo:lo+size], "little")
            other = int.from_bytes(y.bytes[lo:lo+size], "little")
            check(value == FIELDS[x.address] and other == value+0xb70, "wrong layout delta")
            label, dest = "layout", [hex(value),hex(other)]
        elif x.mnemonic == "call" and x.operands[0].type == X86_OP_IMM:
            lo, size = x.imm_offset, x.imm_size
            va, vb = x.operands[0].imm, y.operands[0].imm
            check(va == vb or PAIRS.get(va) == vb, "unexpected direct callee")
            label, dest = "callee", [hex(va),hex(vb)]
        else:
            check(any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in x.operands),
                  "changed non-RIP instruction")
            # 66 0f 62 0d <disp32> at 0x57ccdf3 reports disp_size 2 in
            # Capstone 5.0.7. Re-read the signed RIP displacement in both inputs.
            lo, size = x.disp_offset, 4
            for inst in (x,y):
                check(inst.disp_offset == lo and inst.disp == struct.unpack_from("<i",inst.bytes,lo)[0],
                      "bad RIP encoding")
            check(rip(x) == rip(y), "RIP destination differs")
            label, dest = "same_rip", [hex(rip(x))]
        check(size == 4 and x.bytes[:lo]+x.bytes[lo+4:] == y.bytes[:lo]+y.bytes[lo+4:],
              f"change outside named 4-byte operand {x.address:#x} {x.bytes.hex()} {y.bytes.hex()} {size} {lo}")
        proof.append([hex(x.address), x.bytes.hex(), hex(y.address), y.bytes.hex(), label, dest])
    check({int(r[0],16) for r in proof if r[4]=="layout"} ==
          {s for s in FIELDS if start <= s < start+a["size"]}, "missing layout difference")
    return proof


def controls(image, ins, meta):
    narrow, wide = MAKERS[:2]
    rejected = []
    def reject(name, method):
        try:
            method()
        except ValueError as error:
            rejected.append([name, str(error)])
        else:
            raise ValueError("accepted "+name)
    def changed(site, byte):
        raw = bytearray(image.read(".text", wide, meta[wide]["size"]))
        raw[site-narrow+byte] ^= 1
        rows = decode(raw, wide)
        compare(ins[narrow], rows, meta[narrow], meta[wide])
    for name, site, byte in [
            ("layout", 0x5911e08, 3), ("relative helper", 0x591241b, 1),
            ("GOT displacement", 0x591256e, 2), ("conditional branch", 0x5911e71, 0),
            ("margin mask", 0x591257a, 1)]:
        reject(name, lambda: changed(site, byte))
    altered = json.loads(json.dumps(meta[wide], sort_keys=True))
    altered["exception"]["call_sites"][0]["landing_pad"] = "0x1"
    # +1 is an instruction boundary, so a boundary-only check accepts
    # this substitution. The complete relative LSDA comparison must fail.
    check_sites(ins[wide], altered)
    reject("landing pad at valid instruction", lambda: compare(ins[narrow], ins[wide], meta[narrow], altered))
    altered["exception"]["call_sites"][0]["landing_pad"] = "0x2"
    reject("landing pad inside instruction", lambda: check_sites(ins[wide], altered))
    mem = image.reloc.copy()
    try:
        image.reloc[0x64df508] = (6, "memmove")
        reject("cached import", lambda: calls(image, ins[wide], meta[wide]))
    finally:
        image.reloc = mem
    return rejected


def analyse(image):
    check(len(STARTS) == len(set(STARTS)) == 45, "duplicate checklist start")
    meta = {start: image.record(start) for start in sorted(set(STARTS) | FOCUS | set(CALLERS))}
    selected = sorted(STARTS)
    for x, y in zip(selected, selected[1:]):
        check(x+meta[x]["size"] <= y, "double-counted body")
    print(f"RE-006 #3915 Linux x86-64 node #115 {SHA}")
    print("checklist FDEs",len(STARTS),"bytes",sum(meta[s]["size"] for s in STARTS))
    ins = {}
    for s in sorted(FOCUS | set(CALLERS)):
        rows = decode(image.read(".text", s, meta[s]["size"]), s)
        if s in CALLERS:
            dest, expected = CALLERS[s]
            hits = [i for i,x in enumerate(rows) if x.mnemonic == "call"
                    and x.operands[0].type == X86_OP_IMM and x.operands[0].imm == dest]
            check([rows[i].address for i in hits] == expected, "caller drift")
            meta[s]["calls_into_focus"] = [
                [hex(rows[i].address),rows[i].bytes.hex(),hex(dest)] for i in hits]
            if dest in (0x2360700, 0x5b840b0):
                i = hits[0]
                meta[s]["iterator_setup"] = [
                    [hex(x.address), x.bytes.hex(),x.mnemonic,x.op_str] for x in rows[i-11:i+4]]
        if s in FOCUS:
            ins[s] = rows
            meta[s]["calls"] = calls(image, rows, meta[s])
            meta[s]["instructions"] = len(rows)
            if s in MAKERS:
                margin = [c for c in meta[s]["calls"] if c["target"][-1] == "0x4486790"]
                check(len(margin)==1 and margin[0]["site"] is not None, "missing paired check")
                m = margin[0]
                site = meta[s]["exception"]["call_sites"][m["site"]]
                pad = s+int(site["landing_pad"],16)
                check(pad!=s,"missing paired check cleanup")
                print(f"{s:#x} calls {len(meta[s]['calls'])} paired margin {m['va']} pad {pad:#x}")
                meta[s]["margin_cleanup"] = [[hex(x.address), x.bytes.hex(), x.mnemonic, x.op_str]
                                              for x in rows if x.address >= pad]
    for s in (0x2360700,0x5b840b0):
        projection = [(c["target"][-1],c["site"]) for c in meta[s]["calls"]]
        check(projection==[("0x141e264",0), ("0x6355830",0), ("0x63577f0",0),
                           ("0x1680cbf",1), ("0x141e264",2), ("0x635de30",2),
                           ("_Unwind_Resume",2)],"lookup helper or LSDA role mismatch")
        sites = meta[s]["exception"]["call_sites"]
        check([bool(int(r["landing_pad"],16)) for r in sites]==[False,True,False],
              "lookup landing pad coverage changed")
    locs = {}
    for addr in (0x64b65a0,0x642f8e8,0x6437528,0x64b6648):
        kind, ptr = image.reloc[addr]
        count, line, col = struct.unpack("<QII", image.read(".data.rel.ro", addr+8, 16))
        check(kind == 8 and count<=256, "location layout")
        path = image.read(".rodata", ptr, count)
        owners = [s for s in MAKERS+(0x2360700,0x5b840b0)
                  if any(i.mnemonic=="lea" and any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
                         for o in i.operands) and rip(i)==addr for i in ins[s])]
        check(owners, "unreferenced location")
        print(f"Location {addr:#x} {path.decode()}:{line}:{col}", " ".join(map(hex,owners)))
        locs[hex(addr)] = [hex(ptr),path.decode(),line,col]
    check(locs["0x64b65a0"]==locs["0x642f8e8"] and locs["0x6437528"]==locs["0x64b6648"],
          "Location payloads differ")
    pairs = {}
    for x, y in PAIRS.items():
        proof = compare(ins[x], ins[y], meta[x], meta[y])
        raw = sum(l == r for a,b in zip(ins[x],ins[y]) for l,r in zip(a.bytes,b.bytes))
        print(f"{x:#x}/{y:#x} {len(ins[x])} insns raw {raw}/{meta[x]['size']} differing instructions {len(proof)}")
        pairs[hex(x)] = dict(peer=hex(y),raw_equal=raw,differences=proof)
    failures = controls(image,ins,meta)
    print("controls rejected",len(failures))
    return dict(sha256=SHA, locations=locs, checklist=[hex(x) for x in STARTS],
                records={hex(k):v for k,v in meta.items()}, pairs=pairs, controls=failures)


if __name__ == "__main__":
    with open(lsda.TARGET,"rb") as fp:
        result = analyse(Image(fp))
    data = json.dumps(result,sort_keys=True,indent=1)+"\n"
    if sys.argv[1:]==["--write"]:
        (HERE/"evidence.json").write_text(data)
    else:
        check(len(sys.argv)==1 and data==(HERE/"evidence.json").read_text(),"evidence differs")
    print("evidence.json SHA-256",digest(data.encode()))

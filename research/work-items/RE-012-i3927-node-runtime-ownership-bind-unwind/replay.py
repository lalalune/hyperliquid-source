#!/usr/bin/env python3
"""MIT. Static ELF/LSDA checks and independent Rust cleanup comparison.
Run from repository root. Never executes the captured node or rebuilt object.
"""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records, uleb

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
POLLS = [(0x2a64130, 0x2a64bd7), (0x2b905a0, 0x2b91042)]
DROPS = [(0x2ac88f0, 0x2ab0780), (0x2cab610, 0x2c96c90)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True

def require(ok, label):
    if not ok:
        raise ValueError(label)

def sha(data):
    return hashlib.sha256(data).hexdigest()

class Image:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(sha(self.data) == PIN, "target digest")
        self.sections = sections(self.data)
        _, frames = eh_frame_records(self.data, self.sections)
        self.fdes = {f["start"]: f for f in frames}
        elf = ELFFile(io.BytesIO(self.data))
        self.relocations = {}
        self.imports = {}
        for section in elf.iter_sections():
            if section.name == ".rela.dyn":
                for r in section.iter_relocations():
                    if r["r_info_type"] == 8:
                        self.relocations[r["r_offset"]] = r["r_addend"]
                    elif r["r_info_type"] == 6:
                        symbols = elf.get_section(section["sh_link"])
                        self.imports[r["r_offset"]] = symbols.get_symbol(r["r_info_sym"]).name

    def offset(self, va, size=1):
        matches = [s for s in self.sections if s["type"] != 8 and
                   s["address"] <= va and va + size <= s["address"] + s["size"]]
        require(len(matches) == 1, "file-backed VA")
        s = matches[0]
        return s["offset"] + va - s["address"]

    def read(self, va, size):
        o = self.offset(va, size)
        return self.data[o:o+size]

    def instructions(self, start, end):
        raw = self.read(start, end-start)
        ins = list(MD.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "complete decode")
        return ins

def lsda(im, f):
    """Only the observed omit/indirect-pcrel-sdata4/ULEB encoding is accepted."""
    va = f["lsda"]
    start = im.offset(va)
    data = im.data
    require(data[start:start+2] == bytes.fromhex("ff9b"), "LSDA pointer encodings")
    p = start + 2
    type_delta, p = uleb(data, p, len(data))
    type_base = p + type_delta
    require(data[p] == 1, "LSDA call-site encoding")
    size, p = uleb(data, p+1, len(data))
    end = p + size
    require(end <= type_base, "LSDA table bounds")
    rows = []
    while p < end:
        fields = []
        for _ in range(4):
            v, p = uleb(data, p, end)
            fields.append(v)
        a, n, landing, action = fields
        rows.append([f["start"]+a, f["start"]+a+n,
                     f["start"]+landing if landing else 0, action])
    require(p == end, "LSDA exact end")
    return dict(va=hex(va), raw_header_and_calls=data[start:end].hex(),
                rows=rows)

def call_target(im, i):
    op = i.operands[0]
    if op.type == X86_OP_IMM:
        return dict(kind="direct", destination=hex(op.imm))
    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
        slot = i.address+i.size+op.mem.disp
        if slot in im.imports:
            return dict(kind="dynamic-import", slot=hex(slot), symbol=im.imports[slot])
        require(slot in im.relocations, "RELATIVE call binding")
        return dict(kind="relative-slot", slot=hex(slot),
                    destination=hex(im.relocations[slot]))
    return dict(kind="dynamic-unresolved", operand=i.op_str)

def collect(im):
    result = dict(target_sha256=PIN, coordinate="linked ELF VA; exclusive ends",
                  polls=[], helper_drops=[])
    for start, end in POLLS:
        f = im.fdes[start]
        require(f["end"] == end, "poll FDE extent")
        ins = im.instructions(start, end)
        starts = {i.address for i in ins}
        table = lsda(im, f)
        for a,b,l,act in table["rows"]:
            require(start <= a < b <= end, "call-site extent")
            require(a in starts and (b in starts or b == end), "call-site boundary")
            require(not l or l in starts, "landing boundary")
            require(act in (0,1), "observed action index")
        calls = []
        branches = []
        for i in ins:
            if i.mnemonic == "call":
                row = [r for r in table["rows"] if r[0] <= i.address < r[1]]
                require(len(row) <= 1, "unique LSDA call ownership")
                calls.append(dict(pc=hex(i.address), bytes=i.bytes.hex(),
                                  **call_target(im,i),
                                  lsda=row[0] if row else None))
            elif i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
                target = i.operands[0].imm
                require(target in starts, "poll branch remains at instruction boundary")
                branches.append([hex(i.address), i.mnemonic, hex(target)])
        result["polls"].append(dict(start=hex(start), end=hex(end),
            fde=hex(f["fde"]), file_offset=hex(im.offset(start)),
            body_sha256=sha(im.read(start,end-start)), instructions=len(ins),
            lsda=table, calls=calls, direct_branches=branches))
    for start, target in DROPS:
        f = im.fdes[start]
        require(f["end"] == start+35 and f["lsda"] is None, "helper full FDE")
        ins = im.instructions(start,start+35)
        expected = [
            "cmp byte ptr [rdi + 0x88], 3", f"jne {start+34:#x}",
            "cmp byte ptr [rdi + 0x80], 3", f"jne {start+34:#x}",
            "cmp word ptr [rdi + 0x60], 3", f"jne {start+34:#x}",
            "add rdi, 0x68", f"jmp {target:#x}", "ret "]
        require([i.mnemonic+" "+i.op_str for i in ins] == expected, "three-tag helper")
        require(target in im.fdes, "tail helper FDE start")
        result["helper_drops"].append(dict(start=hex(start), end=hex(start+35),
            fde=hex(f["fde"]), bytes=im.read(start,35).hex(),
            body_sha256=sha(im.read(start,35)), tail_target=hex(target),
            tail_fde_end=hex(im.fdes[target]["end"]),
            local_callers=[c["pc"] for p in result["polls"] for c in p["calls"]
                           if c.get("destination") == hex(start)]))
    return result

# Each ownership assertion is independent of the saved JSON snapshot.
OWNERS = [
    (0x2a64990, 0x2a64b38), (0x2a649b4, 0x2a64b2f),
    (0x2b90df2, 0x2b90f9a), (0x2b90e16, 0x2b90f91),
    (0x2a64614, 0x2a64bd1), (0x2b90a79, 0x2b9103c),
]
FACTS = {
    0x2a64989: "lea rdi, [rip + 0x3a60ee0]",
    0x2a6499d: "lea r9, [rip + 0x3a60ecc]",
    0x2a64b2f: "mov r14, rax",
    0x2a64b32: "mov edi, dword ptr [rsp + 0x78]",
    0x2a64b36: "jmp 0x2a64b3d",
    0x2a64b38: "mov r14, rax",
    0x2a64b3b: "mov edi, ebp",
    0x2b90f91: "mov r14, rax",
    0x2b90f94: "mov edi, dword ptr [rsp + 0x78]",
    0x2b90f98: "jmp 0x2b90f9f",
    0x2b90f9a: "mov r14, rax",
    0x2b90f9d: "mov edi, ebp",
    0x2a64611: "mov rdi, r13",
    0x2b90a76: "mov rdi, r13",
    0x2a64738: "lea r13, [rbx + 0xd0]",
    0x2b90b9a: "lea r13, [rbx + 0xd0]",
    0x2a64626: "movabs rax, 0x8000000000000000",
    0x2a64630: "cmp rsi, rax",
    0x2a64633: "je 0x2a64649",
    0x2a64635: "test rsi, rsi",
    0x2a64638: "je 0x2a64649",
    0x2b90a8f: "test rsi, rsi",
    0x2b90a92: "jle 0x2b91016",
}

def check_owners(record):
    calls = {int(c["pc"],16):c for p in record["polls"] for c in p["calls"]}
    for pc,landing in OWNERS:
        require(calls[pc]["lsda"][2] == landing, "LSDA resource ownership")
    for pc in (0x2a649cf, 0x2a64b3d, 0x2b90e31, 0x2b90f9f):
        require(calls[pc].get("symbol") == "close" and
                calls[pc].get("slot") == "0x64dfe78", "descriptor close binding")

def ownership(im, record):
    check_owners(record)
    original = im.data
    scratch = bytearray(original)
    parser_controls = 0
    for start,_ in POLLS:
        f = im.fdes[start]
        base = im.offset(f["lsda"])
        _,pos = uleb(scratch,base+2,len(scratch))
        # Bad LPStart encoding, call-site encoding, truncated final ULEB field.
        for offset in (base,pos,pos+1):
            old = scratch[offset]
            scratch[offset] = old-1 if offset == pos+1 else old ^ 1
            im.data = scratch
            try:
                lsda(im,f)
            except ValueError:
                parser_controls += 1
            else:
                raise ValueError("LSDA corruption accepted")
            finally:
                scratch[offset] = old
                im.data = original
    decoded = {i.address:i for a,b in POLLS for i in im.instructions(a,b)}
    facts=[]
    for pc,text in FACTS.items():
        i=decoded[pc]
        require(i.mnemonic+" "+i.op_str == text,
                f"instruction fact {pc:#x}: {i.mnemonic} {i.op_str}")
        facts.append(dict(pc=hex(pc),bytes=i.bytes.hex(),instruction=text))
    # Explain the entire five-byte extent delta without claiming relocations
    # or callees equivalent. Only an instruction-shape diagnostic.
    spans=[(0x2a6455d,0x2a64681,0x2b909cd,0x2b90ae3),
           (0x2a64bb4,0x2a64bb9,0x2b91016,0x2b91024)]
    def skeleton(a,b,excluded):
        out=[]
        for i in im.instructions(a,b):
            if any(lo<=i.address<hi for lo,hi in excluded):
                continue
            text=i.mnemonic+" "+i.op_str
            if i.group(cs.CS_GRP_JUMP) or i.mnemonic=="call":
                if i.operands[0].type==X86_OP_IMM:
                    text=i.mnemonic+" DIRECT"
                elif "rip" in i.op_str:
                    text=i.mnemonic+" RIP"
            elif any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands):
                text=i.mnemonic+" "+i.op_str.split("rip")[0]+"RIP"
            out.append((i.size,text))
        return out
    a=skeleton(*POLLS[0],[(x,y) for x,y,_,_ in spans])
    b=skeleton(*POLLS[1],[(x,y) for _,_,x,y in spans])
    require(a==b,"outside two unwind ranges: equal instruction shapes")
    controls=0
    for pc,_ in OWNERS:
        changed=copy.deepcopy(record)
        c=next(c for p in changed["polls"] for c in p["calls"] if c["pc"]==hex(pc))
        c["lsda"][2]+=1
        try: check_owners(changed)
        except ValueError: controls+=1
        else: raise ValueError("redirected landing accepted")
    for pc in (0x2a649cf,0x2a64b3d,0x2b90e31,0x2b90f9f):
        changed=copy.deepcopy(record)
        c=next(c for p in changed["polls"] for c in p["calls"] if c["pc"]==hex(pc))
        c["slot"]="0x64dfe80"
        try: check_owners(changed)
        except ValueError: controls+=1
        else: raise ValueError("redirected close accepted")
    return dict(facts=facts,ownership_controls_rejected=controls,
        lsda_parser_controls_rejected=parser_controls,
        excluded_unwind_spans=[[hex(x) for x in row] for row in spans],
        outside_equal_instruction_shapes=len(a),
        shape_normalization="Direct control targets and RIP displacements omitted; diagnostic only")

def compare(source, target, start, destination):
    require(len(source) == len(target) == 35, "comparison extent")
    require(source[:30] == target[:30] and source[34:] == target[34:],
            "31 unmasked bytes")
    require(target[29] == 0xe9 and
            start+34+struct.unpack_from("<i", target,30)[0] == destination,
            "tail target binding")
    return sum(a == b for a,b in zip(source,target))

def compile_and_compare(im, work):
    work.mkdir(parents=True,exist_ok=True)
    objects = []
    for name in ("first", "repeat"):
        output = work / (name+".o")
        command = ["rustc", "--edition=2024", "--crate-type=lib", "--emit=obj",
                   "-C", "opt-level=3", "-C", "panic=abort", "-C",
                   "relocation-model=static", str(HERE/"operation_drop.rs"),
                   "-o", str(output)]
        subprocess.run(command,check=True)
        objects.append(output.read_bytes())
    require(objects[0] == objects[1], "two identical object builds")
    elf = ELFFile(io.BytesIO(objects[0]))
    code = elf.get_section_by_name(".text.operation_drop").data()
    sym = elf.get_section_by_name(".symtab").get_symbol_by_name("operation_drop")
    require(len(sym) == 1 and sym[0]["st_size"] == 35, "full source STT_FUNC")
    reloc = list(elf.get_section_by_name(".rela.text.operation_drop").iter_relocations())
    require(len(reloc) == 1 and reloc[0]["r_offset"] == 30 and
            reloc[0]["r_info_type"] == 4 and reloc[0]["r_addend"] == -4,
            "one compiler PLT32 relocation")
    symbol = elf.get_section_by_name(".symtab").get_symbol(reloc[0]["r_info_sym"]).name
    require(symbol == "release_error", "declared external helper")
    rows = []
    rejected = 0
    for start,destination in DROPS:
        target = im.read(start,35)
        equal = compare(code,target,start,destination)
        # Exercise structural/binding checks directly, after authenticating the input.
        # No mutation is passed off as a genuine ELF or executed.
        mutations = []
        for offset in range(35):
            changed = bytearray(target)
            changed[offset] ^= 1
            mutations.append(bytes(changed))
        mutations += [target[:-1], im.read(start+1,35)]
        for changed in mutations:
            try:
                compare(code,changed,start,destination)
            except ValueError:
                rejected += 1
            else:
                raise ValueError("mutation incorrectly accepted")
        rows.append(dict(start=hex(start), target_bytes=35, source_bytes=35,
                         raw_equal_bytes=equal, equal_outside_relocation=31,
                         tail_target=hex(destination)))
    return dict(rustc=subprocess.check_output(["rustc","--version"],text=True).strip(),
        source_sha256=sha((HERE/"operation_drop.rs").read_bytes()),
        object_sha256=sha(objects[0]), source_body_hex=code.hex(),
        source_body_sha256=sha(code), identical_builds=2,
        relocation=dict(offset=30,width=4,type="R_X86_64_PLT32",addend=-4,symbol=symbol),
        comparisons=rows, rejected_controls=rejected)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--work",type=Path,default=ROOT/"work/worker11/replay")
    args=parser.parse_args()
    im=Image()
    record=collect(im)
    record["ownership"]=ownership(im,record)
    record["rust_comparison"]=compile_and_compare(im,args.work)
    record["capstone"]=cs.__version__
    encoded=json.dumps(record,indent=2)+"\n"
    path=HERE/"records.json"
    if args.write:
        path.write_text(encoded, encoding="utf-8")
    else:
        require(json.loads(path.read_text(encoding="utf-8")) == record, "saved evidence replay")
    print("PASS: 2 complete poll FDEs and LSDAs; 2 independently compiled 35-byte helpers")
    print("PASS: 31/31 non-relocation bytes per helper; declared tail destinations bound")
    print("PASS: 74/74 byte, relocation and boundary mutations rejected; two identical builds")
    print("PASS: 10/10 LSDA/close redirections rejected; two unwind ranges explain extent delta")
    print("PASS: 6/6 LSDA encoding/truncation controls rejected")
    print("Calls:",*[len(p["calls"]) for p in record["polls"]])
    print("LSDA rows:",*[len(p["lsda"]["rows"]) for p in record["polls"]])
    print("No poll identity, helper implementation closure or component gate claimed.")

if __name__ == "__main__":
    main()

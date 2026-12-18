"""Static RE-006 journal representation check for Linux node #115."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/"tools"))
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT/"artifacts/node/115/hl-node"
CASES = {
    0x593a7a0:(696,0x93705c,0x5b65890),
    0x593b2f0:(696,0x9370a0,0x51f9c70),
    0x593be40:(712,0x9370e4,0x51fa7a0),
    0x593cad0:(712,0x937128,0x5b65c60),
}
FIELDS = dict(Small="[u64;9]",Nested="Detailed",Text="Description",Many="Vec<Entry>",
              Single="Single",Event="Event",Pending="Pending",Ready="Enriched",Saved="Remaining")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def source(width):
    root = ROOT/"research/work-items"
    sweep = (root/"RE-006-i3915-user-snapshot-sweeps/sweep.rs").read_bytes()
    drop = (root/"RE-006-i3915-book-event-release/record.rs").read_bytes()
    check(sha(sweep)=="f8115e652601e5f73e625cd4ba6ab9f479936673d5aa6490ad3b1bf16cc20773","allocator")
    check(sha(drop)=="9b4cc80b98d760be87f0255c7a8ac2e85c5fc0a7e86ca162906d2787872d469b","payloads")
    allocator = sweep.decode().split("mod l1_map;")[0]
    types = drop.decode().split("extern crate base;")[1].split("pub enum Record {")[0]
    if width==712:
        types = types.replace("const DELTA: usize = 8;", "const DELTA: usize = 0;")
    return allocator+types+(HERE/"journal.rs").read_text()


def constructors(p, run, src):
    # Examine constant stores in compiler IR. No fabricated enum values.
    names = []
    for t in ("Incoming","Outgoing"):
        for key,ty in FIELDS.items():
            if key=="Pending" and t=="Outgoing":
                continue
            extra = ",std::marker::PhantomPinned" if (t,key)==("Incoming","Ready") else ""
            name = "make_"+t+key
            names.append(name)
            src += f"\n#[unsafe(no_mangle)] pub fn {name}(x:{ty})->{t}{{{t}::{key}(x{extra})}}\n"
        name = "make_"+t+"None"
        names.append(name)
        src += f"#[unsafe(no_mangle)] pub fn {name}()->Option<{t}>{{None}}\n"
    (p/"tags.rs").write_text(src)
    run("--crate-type=rlib","--emit=llvm-ir","-A","non-snake-case","tags.rs")
    ir = (p/"tags.ll").read_text()
    out = {}
    for name,body in re.findall(r"define [^\n]+@(make_\w+)([^}]+)\}",ir):
        tags = re.findall(r"store i64 (\d+),",body)
        sizes = re.findall(r"i64 (\d+), i1 false",body)
        check(len(tags)<=1 and len(sizes)<=1,"constructor lowering")
        out[name] = [int(tags[0]) if tags else None, int(sizes[0]) if sizes else None]
    for name,other in re.findall(r"^@(make_\w+) = [^\n]*alias [^\n]+@(make_\w+)$",ir,re.M):
        out[name] = out[other]
    check(set(names)==set(out),"all constructors")
    return out


def build(width, wrapper=False):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        p = Path(tmp)
        def run(*args):
            subprocess.run(["rustc","+1.95.0","--edition=2024","-Copt-level=3","-Coverflow-checks=yes",
                            "-Crelocation-model=pie",*args],check=True,cwd=p)
        src = source(width)
        if wrapper:
            src = re.sub(r"pub enum Detailed [{][^}]+[}]", "#[repr(C)] pub struct Detailed(Data, [u64; 11]);", src)
        (p/"batch.rs").write_text(src)
        run("--test","batch.rs","-o","host")
        tests = subprocess.check_output(["./host","--test-threads=1"],cwd=p,text=True)
        check("3 passed; 0 failed" in tests,"host tests")
        tags = constructors(p,run,src)
        run("--crate-type=staticlib","-Ccodegen-units=4","-Csave-temps","-Clto=thin",
            "-Cllvm-args=--threads=3","batch.rs")
        bodies = {}
        for path in sorted(p.glob("batch.batch*.rcgu.o")):
            e = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = e.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym["st_info"]["type"]!="STT_FUNC" or not sym["st_size"]:
                    continue
                name = sym.name
                if name!="dispatch":
                    m = re.search(r"drop_in_place\$LT\$batch\.\.(Incoming|Outgoing|Event|Description|Detailed|Remaining|Inline)\$GT\$",name)
                    if not m or sym["st_info"]["bind"]!="STB_LOCAL":
                        continue
                    name = m[1]
                s = e.get_section(sym["st_shndx"])
                check(sym["st_value"]==0 and sym["st_size"]==s.data_size,"function boundary")
                reloc = e.get_section_by_name(".rela"+s.name)
                rows = []
                for r in reloc.iter_relocations():
                    ref = symbols.get_symbol(r["r_info_sym"])
                    label = ref.name or e.get_section(ref["st_shndx"]).name
                    rows.append((r["r_offset"],r["r_info_type"],r["r_addend"],label))
                key = name if name not in bodies else name+"_copy"
                check(key not in bodies,"duplicate")
                bodies[key] = dict(raw=s.data().hex(),fields=rows)
                if name=="dispatch":
                    table = e.get_section_by_name(".rela.rodata.dispatch")
                    pcs = []
                    for r in table.iter_relocations():
                        ref = symbols.get_symbol(r["r_info_sym"])
                        check(r["r_info_type"]==2 and ref["st_shndx"]==sym["st_shndx"],"jump field")
                        i = r["r_offset"]
                        check(i==4*len(pcs),"table sequence")
                        pcs.append(r["r_addend"]-(i if i<36 else i-36))
                    check(len(pcs)==17 and all(0<=i<s.data_size for i in pcs),"tables")
                    bodies[key].update(jump_targets=pcs)
        return dict(source=sha(src.encode()),constructors=tags,objects=bodies)


# Each set of signed displacements is relative to its own table base.
TABLES = {
    696: ([0x15c,0x2ca,0x207,0x24d,0x1af,0x3b9,0x40b,0x299,0x85d],
          [0xac2,0xb0b,0xa6c,0xb21,0xa98,0xae1,0xaae,0xa82]),
    712: ([0x130,0x3f8,0x274,0x2d5,0x19c,0x453,0x514,0x330,0x985],
          [0xc0c,0xc54,0xbb6,0xc6a,0xbcc,0xc3e,0xbf8,0xbe2]),
}
CALLERS = {
    0x593a7a0: [(0x54a7160,0x9ad)],
    0x593b2f0: [(0x54a7c70,0x9ad)],
    0x593be40: [(0x55c49c0,0x23b),(0x55c7b00,0x23f)],
    0x593cad0: [(0x55c46c0,0x23b),(0x55c7e10,0x23f)],
}
CS = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)


def instructions(code, start):
    pc = start
    result = {}
    for va, size, op, arg in CS.disasm_lite(code,start):
        check(pc==va,"coverage")
        result[va-start] = (op+" "+arg).strip()
        pc += size
    check(pc==start+len(code),"truncated")
    return result


def observe(start, body, rodata, dyn):
    w,base,consumer = CASES[start]
    perp = w==696
    raw = body(start)
    ins = instructions(raw,start)
    check((len(raw),len(ins))==((2883,568) if perp else (3206,617)),"FDE shape")
    xrefs = {}
    for caller,site in CALLERS[start]:
        call = instructions(body(caller),caller)[site]
        check(call==f"call {start:#x}","xref")
        xrefs[hex(caller+site)] = call
    expected = {
        (0x391 if perp else 0xad9):f"add rbp, {w:#x}",
        0xd0:f"mov r12, qword ptr [rbp - {w:#x}]",0xd7:"cmp r12, 0xb",
        0xdb:f"je {start+(0x8ce if perp else 0xb0c):#x}",
        (0x38c if perp else 0xad4):f"call {consumer:#x}",
    }
    if perp:
        sites = [0x14c,0xa5c]
        default = 0xaf7
        expected.update({
            0x137:"mov rcx, r12",0x13a:"sub rcx, 2",0x13e:"mov eax, 7",
            0x143:"mov qword ptr [rsp + 0x30], rcx",0x148:"cmovae rax, rcx",
            0x153:"movsxd rax, dword ptr [rcx + rax*4]",0x157:"add rax, rcx",0x15a:"jmp rax",
            0xa43:"cmp r12, 2",0xa47:"mov eax, 7",0xa4c:"cmovae rax, qword ptr [rsp + 0x30]",
            0xa52:"cmp rax, 7",0xa56:f"ja {start+default:#x}",
            0xa63:"movsxd rax, dword ptr [rcx + rax*4]",0xa67:"add rax, rcx",0xa6a:"jmp rax",
            0x299:"mov edx, 0x2b8",0x29e:"lea rdi, [rsp + 0x3a8]",0x2a6:"lea rsi, [rsp + 0x660]",
            0x40b:"movzx r14d, byte ptr [rsp + 0x8ea]",0x414:"mov edx, 0x278",
            0x424:"lea rsi, [rsp + 0x668]",0x777:"mov qword ptr [rsp + 0x20], rax",
            0x77c:"mov r14, rdx",0x78f:"mov edx, 0x278",0x794:"lea rdi, [rsp + 0x3a8]",
            0x7de:"mov rax, qword ptr [rsp + 0x20]",0x7e3:"mov qword ptr [rsp + 0x620], rax",
            0x7eb:"mov qword ptr [rsp + 0x628], r14",0x7f8:"mov qword ptr [rsp + 0x630], rax",
        })
        indirect = {0x771:0x448a370,0x789:0x4487910}
        destination = "mov qword ptr [rsp + 0x3a8], "
    else:
        sites = [0x11b,0xba1]
        default = 0xc2b
        expected.update({
            0x10b:"mov rdx, r12",0x10e:"sub rdx, 2",0x112:"mov eax, 7",0x117:"cmovb rdx, rax",
            0x122:"mov qword ptr [rsp + 0x70], rdx",0x127:"movsxd rax, dword ptr [rcx + rdx*4]",
            0x12b:"add rax, rcx",0x12e:"jmp rax",0xb95:"cmp qword ptr [rsp + 0x70], 7",
            0xb9b:f"ja {start+default:#x}",0xba8:"mov rcx, qword ptr [rsp + 0x70]",
            0xbad:"movsxd rcx, dword ptr [rax + rcx*4]",0xbb1:"add rcx, rax",0xbb4:"jmp rcx",
            0x356:"mov edx, 0x258",0x36c:"mov rax, qword ptr [rsp + 0x7b0]",
            0x374:"mov qword ptr [rsp + 0x50], rax",0x379:"mov rax, qword ptr [rsp + 0x7b8]",
            0x514:"movzx r12d, byte ptr [rsp + 0x7c2]",0x51d:"mov edx, 0x288",
            0x522:"lea rdi, [rsp + 0xb78]",0x8ac:"mov qword ptr [rsp + 0x50], rax",
            0x8b1:"mov qword ptr [rsp + 0x48], rdx",0x8cb:"mov r12, qword ptr [rsp + 0xb78]",
            0x9de:"mov qword ptr [rsp + 0x260], r12",0xa27:"mov rax, qword ptr [rsp + 0x50]",
            0xa2c:"mov qword ptr [rsp + 0x4e8], rax",0xa34:"mov rax, qword ptr [rsp + 0x48]",
            0xa39:"mov qword ptr [rsp + 0x4f0], rax",
            0xa46:"mov qword ptr [rsp + 0x4f8], rax",
        })
        indirect = {0x8a6:0x3c118e0,0x8c5:0x3c0dea0}
        destination = "mov r12d, "
    resolved = {}
    for site,target in indirect.items():
        check(raw[site:site+2]==b"\xff\x15","indirect call")
        slot = start+site+6+struct.unpack_from("<i",raw,site+2)[0]
        check(dyn[slot]==target,"indirect target")
        resolved[hex(site)] = [hex(slot),hex(target)]
    tables = []
    for i,site in enumerate(sites):
        va = start+site+7+struct.unpack_from("<i",raw,site+3)[0]
        register = "rax" if i and not perp else "rcx"
        check(ins[site].startswith("lea "+register+", [rip ") and va==base+36*i,"table VA")
        b = rodata(va,4*(9-i))
        def valid(blob):
            entries = [va+d-start for d, in struct.iter_unpack("<i",blob)]
            return entries==TABLES[w][i] and all(pc in ins for pc in entries)
        check(valid(b),"table")
        for j in range(len(b)):
            check(not valid(b[:j]+bytes([b[j]^1])+b[j+1:]),"table corruption")
        tables.append(dict(va=hex(va),raw=b.hex(),targets=list(map(hex,TABLES[w][i]))))
    normal,cleanup = TABLES[w]
    stores = {}
    for tag in [2,3,4,5,6,7,10]:
        begin = normal[tag-2]
        end = min((p for p in normal if p>begin),default=sites[1])
        outputs = [(p,v) for p,v in ins.items() if begin<=p<end and v.startswith(destination)
                   and v[len(destination):].isdigit()]
        check(len(outputs)==1 and outputs[0][1]==destination+str(9 if tag==10 else tag),"output tag")
        stores[tag] = hex(outputs[0][0])
    drops = [0x594c310,0x59545c0,0x5957340,0x59480c0,0x5949290,0x5955290,0x594af20,0x59485b0,0x5948b60]
    if not perp:
        drops[0],drops[3],drops[4],drops[6],drops[7] = 0x594d4d0,0x594a240,0x594b2c0,0x594c490,0x594ac40
    for i,(pc,callee) in enumerate(zip(cleanup+[default],drops,strict=True)):
        call = next(p for p,v in ins.items() if p>=pc and v.startswith("call "))
        expected[call] = f"call {callee:#x}"
        arg = (0x58 if perp else 0x78) if not i else (0x660 if perp else 0x528)+(0 if i==7 else 8)
        expected[max(p for p in ins if p<call)] = f"lea rdi, [rsp + {arg:#x}]"
    for pc,value in expected.items():
        check(ins[pc]==value,f"{start:#x}+{pc:#x} {ins[pc]} vs {value}")
    points = set(expected)|set(sites)|set(indirect)|{int(s,16) for s in stores.values()}
    return dict(end=hex(start+len(raw)),sha256=sha(raw),instructions=len(ins),xrefs=xrefs,
                tables=tables,stores=stores,drops=list(map(hex,drops)),indirect=resolved,
                sample={hex(pc):ins[pc] for pc in sorted(points)})


def assess(w,probe,body):
    tags = probe["constructors"]
    for i,key in enumerate(FIELDS):
        size = [72,296,184,24,w-24,152,w-16,w,40][i]
        tag = None if key=="Ready" else i+2
        check(tags["make_Incoming"+key]==[tag,size],"input "+key)
        if key!="Pending":
            check(tags["make_Outgoing"+key]==[9 if key=="Saved" else tag,size],"output "+key)
    check(tags["make_IncomingNone"]==[11,None] and tags["make_OutgoingNone"]==[10,None],"niches")
    objects = probe["objects"]
    def compare(key,addr):
        obj = objects[key]
        local = bytes.fromhex(obj["raw"])
        target = body(addr)
        fields = set()
        for offset,kind,_,_ in obj["fields"]:
            check(kind in (2,4,9,41,42) and 0<=offset<=len(local)-4,f"RELA type {kind}")
            fields.update(range(offset,offset+4))
        delta = [i for i,(a,b) in enumerate(zip(local,target)) if a!=b]
        outside = [i for i in delta if i not in fields]
        raw = min(len(local),len(target))-len(delta)
        print(w,key,hex(addr),len(local),len(target),raw,len(fields),len(outside))
        return dict(key=key,target=hex(addr),target_sha256=sha(target),length=len(target),
                    common_equal=raw,nonfield_differences=len(outside),
                    extra_target=len(target)-len(local),mismatch_offsets=delta)
    perp = w==696
    rows = []
    for start,(width,_,_) in CASES.items():
        if width==w:
            row = compare("dispatch",start)
            check(row["extra_target"]>0,"dispatch incomplete")
            rows.append(row)
    obj = objects["dispatch"]
    code = instructions(bytes.fromhex(obj["raw"]),0)
    check(all(pc in code for pc in obj["jump_targets"]),"local table targets")
    check(code[0x527]=="dec rax" and code[0x52a]=="cmp rax, 7","local cleanup default")
    probes = dict(Incoming=0x5947550 if perp else 0x5948db0,Outgoing=0x5945ff0,
                  Detailed=0x59545c0,Description=0x5957340,Event=0x5955290,Remaining=0x5948b60,
                  Inline=0x5949290 if perp else 0x594b2c0,Inline_copy=0x5949290 if perp else 0x594b2c0)
    for key,addr in probes.items():
        row = compare(key,addr)
        want = 24 if key=="Outgoing" and not perp else 0
        check(row["extra_target"]==0 and row["nonfield_differences"]==want,"drop "+key)
        rows.append(row)
    if perp:
        # Same constructor tag and length, distinct order of cleanup blocks.
        control = build(w,wrapper=True)
        check(control["constructors"]==tags,"wrapper layout control")
        objects["Wrapped"] = control["objects"]["Detailed"]
        row = compare("Wrapped",0x59545c0)
        check(row["extra_target"]==0 and row["nonfield_differences"]==54,"wrapper control")
        rows.append(row)
    probe.update(comparisons=rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    data = NODE.read_bytes()
    check(sha(data)==SHA,"node #115")
    elf = ELFFile(io.BytesIO(data))
    def reader(name):
        section = elf.get_section_by_name(name)
        def read(va,n):
            pos = va-section["sh_addr"]
            check(0<=pos and pos+n<=section["sh_size"],name)
            off = section["sh_offset"]+pos
            return data[off:off+n]
        return read
    text = reader(".text")
    rodata = reader(".rodata")
    ends = {r["start"]:r["end"] for r in fde_extents.eh_frame_records(data)[1]}
    def body(addr):
        return text(addr,ends[addr]-addr)
    rela = elf.get_section_by_name(".rela.dyn").data()
    dyn = {slot:add for slot,kind,add in struct.iter_unpack("<QQq",rela) if kind==8}
    print("node #115",SHA,"capstone",capstone.__version__,"pyelftools",elftools.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).strip())
    report = dict(sha256=SHA,routines={},builds={})
    for start in CASES:
        item = observe(start,body,rodata,dyn)
        print(hex(start),item["end"],item["instructions"],"68 table mutations rejected")
        report["routines"][hex(start)] = item
    print("width object target local_B target_B equal_at_same_offset RELA_B differing_outside_fields_in_overlap")
    for width in [696,712]:
        probe = build(width)
        check(probe==build(width),"independent rebuild")
        assess(width,probe,body)
        report["builds"][width] = probe
    payload = (json.dumps(report,sort_keys=True,separators=(",",":"))+"\n").encode()
    path = HERE/"comparison.json"
    if args.write:
        path.write_bytes(payload)
    check(path.read_bytes()==payload,"comparison drift")
    print("comparison.json",sha(payload))


if __name__=="__main__":
    main()

"""RE-006 #3915. Resolve both perp cursors and the ExL operation on node #115."""
import os
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = "research/work-items/" + HERE.name
BASE = ROOT / "research/work-items/RE-006-node115-orderbook-fde-rebuild"
SRC = BASE / "lib_pie.rs"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIB = "74d805999311402e21cb5f7173889fc8f0c7d2da1ff0a53fa952b1eb7ba3ef3b"
sys.path.insert(0, str(ROOT / "tools"))
import byte_windows_io
import fde_extents


STUBS = "19f98fda2965ae30f0f22527c77c0d1556c53992e2f1363942786023521bc7b6"
OP = 0x559cb10
CURSORS = {0x55e9dd0:0x5573810,0x55e9f00:0x55739e0}
MSG = b"called `Result::unwrap()` on an `Err` value"
# Source symbol checks in relocation order. Location sections are anonymous.
CUR = [
    (0x59,4,"L1Err","err"),(0xc0,2,".data.rel.ro.","books"),
    (0xc6,9,"option13unwrap_failed","option"),(0xd5,2,".rodata.","msg"),
    (0xdc,2,".data.rel.ro.","vtable"),(0xe3,2,".data.rel.ro.","dex"),
    (0xf1,9,"result13unwrap_failed","result"),(0xfe,4,"L1Err","err"),
    (0x106,9,"panic_in_cleanup","panic"),(0x111,4,"OuterDiff2b8","scratch"),
    (0x119,4,"_Unwind_Resume","resume"),(0x11f,9,"panic_in_cleanup","panic"),
]
FULL = [
    (0x97,4,"L1Err","err"),(0x128,4,"7book_op","book"),(0x14c,4,"5flush","flush"),
    (0x1bb,2,".data.rel.ro.","books"),(0x1c1,9,"option13unwrap_failed","option"),
    (0x1d1,2,".rodata.","msg"),(0x1d8,2,".data.rel.ro.","vtable"),
    (0x1df,2,".data.rel.ro.","dex"),(0x1ef,9,"result13unwrap_failed","result"),
    (0x1fe,4,"OpOut","out"),(0x20d,4,"SpotEv2b8","pending"),
    (0x215,9,"panic_in_cleanup","panic"),(0x222,4,"L1Err","err"),
    (0x22a,9,"panic_in_cleanup","panic"),(0x237,4,"OuterDiff2b8","scratch"),
    (0x23f,4,"_Unwind_Resume","resume"),(0x245,9,"panic_in_cleanup","panic"),
]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()



def compile_all():
    # Put the two unwraps in distinct spans and model the pending row stride
    # from both the Vec cleanup and the receiving journal.
    src = SRC.read_text().replace("macro_rules! perp_cursor {", """#[inline]
    pub fn get_book(dex: &PerpDex, i: usize) -> &Book {
        dex.books.get(i).unwrap()
    }
    macro_rules! perp_cursor {""")
    src = src.replace("dex.books.get(local).unwrap()", "crate::cursor::get_book(dex, local)")
    start = src.index("pub mod perp_op {")
    end = src.index("    perp_op!(m_2c3f390", start)
    src = src[:start]+src[start:end].replace("OuterDiff2c8","SpotEv2b8")+src[end:]
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as td:
        p = Path(td)
        (p/"lib_pie.rs").write_text(src)
        (p/"stubs.rs").write_bytes((BASE/"stubs.rs").read_bytes())
        cores = ",".join(map(str, sorted(os.sched_getaffinity(0))[:3]))
        flags = ["taskset","-c",cores,"rustc","+1.95.0","--edition=2021","-Copt-level=3"]
        subprocess.run(flags+["--crate-name","ob_stubs","--crate-type=rlib","stubs.rs"],cwd=p,check=True)
        subprocess.run(flags+["--crate-name","ob_pie","--crate-type=lib","-Coverflow-checks=yes",
                              "-Ccodegen-units=256","-Csave-temps","-Crelocation-model=pie",
                              "--extern","ob_stubs=libob_stubs.rlib","lib_pie.rs"],cwd=p,check=True)
        out = {}
        for path in p.glob("*.rcgu.o"):
            extract(path,out)
        check(set(out)=={OP,*CURSORS},"three functions")
        return sha(src.encode()),out


def extract(path,out):
    e = ELFFile(io.BytesIO(path.read_bytes()))
    syms = e.get_section_by_name(".symtab")
    for sym in syms.iter_symbols():
        if sym["st_info"]["type"]!="STT_FUNC" or not sym["st_size"]:
            continue
        a = next((a for a in (OP,*CURSORS) if f"_t{a:x}17h" in sym.name),None)
        if a is None:
            continue
        check(a not in out,"duplicate symbol")
        idx = sym["st_shndx"]
        sec = e.get_section(idx)
        check(sym["st_value"]==0 and sym["st_size"]==sec.data_size==(585 if a==OP else 291),"section")
        rel = e.get_section_by_name(".rela"+sec.name)
        check(rel["sh_info"]==idx,"RELA link")
        spec = FULL if a==OP else CUR
        rows = []
        for r,(_,kind,_,role) in zip(rel.iter_relocations(),spec,strict=True):
            s = syms.get_symbol(r["r_info_sym"])
            label = s.name or e.get_section(s["st_shndx"]).name
            rows.append((r["r_offset"],r["r_info_type"],r["r_addend"],label))
            if kind==2:
                blob = e.get_section(s["st_shndx"]).data()
                if role=="msg":
                    check(blob==MSG,"message")
                elif role=="vtable":
                    check(struct.unpack_from("<QQ",blob,8)==(112,16),"error vtable layout")
                    table = e.get_section(s["st_shndx"])
                    pointers = {}
                    for slot in e.get_section_by_name(".rela"+table.name).iter_relocations():
                        ref = syms.get_symbol(slot["r_info_sym"])
                        pointers[slot["r_offset"]] = ref.name or e.get_section(ref["st_shndx"]).name
                    check(set(pointers)=={0,24} and "L1Err" in pointers[0]
                          and "drop_in_place" in pointers[0] and "fmt..Debug" in pointers[24],"vtable roles")
                elif role=="books":
                    check(struct.unpack_from("<II",blob,16)==(197,26),"get_book span")
                elif role=="dex":
                    check(struct.unpack_from("<II",blob,16)==({OP:465,0x55e9dd0:217,0x55e9f00:216}[a],5),
                          "dex macro span")
        check(len({r[3] for r in rows if r[1]==2})==4,"distinct Location sections")
        fr = e.get_section_by_name(".eh_frame").data()
        labels = {r["r_offset"]:syms.get_symbol(r["r_info_sym"])
                  for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                  if r["r_info_type"]==2 and r["r_addend"]==0}
        pc, = [i for i,s in labels.items() if s["st_shndx"]==idx and s["st_value"]==0]
        ls = e.get_section(labels[pc+9]["st_shndx"])
        check(ls.name==".gcc_except_table"+sec.name[5:] and ls.data_size==(64 if a==OP else 48),"LSDA")
        c = pc-4-struct.unpack_from("<I",fr,pc-4)[0]
        check(labels[c+19].name=="DW.ref.rust_eh_personality","personality")
        size = struct.unpack_from("<I",fr,pc-8)[0]+4
        check(size==(84 if a==OP else 76),"object FDE")
        out[a] = sec.data(),rows,fr[c:c+32],fr[pc-8:pc-8+size],ls.data()


def place(a,raw,rows,dest):
    spec = FULL if len(raw)==585 else CUR
    check(len(raw) in (585,291) and set(dest)=={r[3] for r in spec},"roles")
    buf = bytearray(raw)
    for (i,k,add,label),(off,kind,part,role) in zip(rows,spec,strict=True):
        if k==2:
            op = bytes.fromhex({"books":"488d3d","msg":"488d3d","vtable":"488d0d","dex":"4c8d05"}[role])
        else:
            op = bytes.fromhex({4:"e8",9:"ff15"}[k])
        check((i,k,add)==(off,kind,-4) and part in label and raw[i:i+4]==bytes(4)
              and raw[i-len(op):i]==op,"binding")
        struct.pack_into("<i",buf,i,dest[role]+add-a-i)
    return bytes(buf)


def main():
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--register", action="store_true")
    args = ap.parse_args()
    data = NODE.read_bytes()
    check(sha(data)==SHA and sha(SRC.read_bytes())==LIB, "input digests")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).strip())
    check(sha((BASE/"stubs.rs").read_bytes())==STUBS,"stubs")
    source,obj = compile_all()
    check((source,obj)==compile_all(),"reproducibility")
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]:f for f in fde_extents.eh_frame_records(data)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    def read(sec,a,n):
        s = elf.get_section_by_name(sec)
        i = a-s["sh_addr"]
        check(0 <= i < i+n <= s.data_size, sec)
        off = s["sh_offset"]+i
        return data[off:off+n]

    def body(a):
        return read(".text",a,fdes[a]["end"]-a)

    def field(a,off,op):
        b = body(a)
        ins = {x+n-a-4:(mn,arg,n) for x,n,mn,arg in cs.disasm_lite(b,a)}
        m,arg,n = ins[off]
        check(m==op and ((n==5 and op=="call") or (n==7 and op=="lea" and "rip" in arg)), "xref")
        return a+off+4+struct.unpack_from("<i",b,off)[0]

    def call(a,off):
        return field(a,off+1,"call")

    dyn = {x:y for x,k,y in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()) if k==8}
    def got(target):
        s = elf.get_section_by_name(".got")
        slot, = [x for x,y in dyn.items() if y==target and s["sh_addr"] <= x < s["sh_addr"]+s.data_size]
        return slot

    table = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(table["sh_link"])
    jump, = [r["r_offset"] for r in table.iter_relocations() if r["r_info_type"]==7
             and syms.get_symbol(r["r_info_sym"]).name=="_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    b = plt.data()
    resume, = [plt["sh_addr"]+i for i in range(len(b)-5) if b[i:i+2]==b"\xff\x25"
               and plt["sh_addr"]+i+6+struct.unpack_from("<i",b,i+2)[0]==jump]
    check(dyn[0x64efa28]==0x5cad7b0,"personality cell")

    # Independent ExM operation. ExL changes the main call pair.
    sibling = 0x5593ec0
    common = dict(books=field(sibling,0x1bb,"lea"),msg=field(sibling,0x1d1,"lea"),
                  vtable=field(sibling,0x1d8,"lea"),dex=field(sibling,0x1df,"lea"),
                  err=call(sibling,0x96),scratch=call(sibling,0x236),resume=resume,
                  option=got(0x1680c10),result=got(0x1680c30),panic=got(0x1680cab))
    for role,path,line,col in [("books",b"l1/src/books.rs",19,47),
                              ("dex",b"l1/src/dex_registry/perp_dex.rs",34,33)]:
        loc = common[role]
        check(struct.unpack("<QII",read(".data.rel.ro",loc+8,16))==(len(path),line,col)
              and read(".rodata",dyn[loc],len(path))==path,"Location "+role)
    vt = common["vtable"]
    check(dyn[vt]==common["err"]==call(sibling,0x221) and dyn[vt+24]==0x46ef6d0
          and struct.unpack("<QQ",read(".data.rel.ro",vt+8,16))==(112,16),"vtable")
    check(read(".rodata",common["msg"],len(MSG))==MSG,"panic text")
    witness = 0x54cfa90
    check(call(witness,0x1b41)==OP,"operation caller")
    op = dict(common,book=call(witness,0x1db8),flush=call(witness,0x1de8),
              out=call(sibling,0x1fd),pending=call(sibling,0x20c))
    check(op["flush"]==call(CURSORS[0x55e9dd0],0xe2) and op["book"]!=call(sibling,0x127)
          and op["flush"]!=call(sibling,0x14b),"operation pairing")
    for va in (op["pending"],op["scratch"]):
        check(len(body(va))==194 and call(va,0x30)==call(va,0x90)==0x5b0cb20,"drop")
        asm = {i-va:(m,arg) for i,n,m,arg in cs.disasm_lite(body(va),va)}
        check(asm[0x42]==asm[0xa2]==("imul","rsi, rax, 0x2b8"),"allocation stride")
    check(op["scratch"]!=op["pending"],"separate vector helpers")
    check(all(va in fdes for va in (op["book"],op["flush"],op["err"],op["out"],dyn[vt+24])),"boundaries")
    flush = {i-op["flush"]:(m,arg) for i,n,m,arg in cs.disasm_lite(body(op["flush"]),op["flush"])}
    check(flush[0x391]==("add","rbp, 0x2b8"),"receiving journal stride")
    # Distinguish the book callee from its same-length sibling without
    # consulting the candidate operation's own call operands.
    partners = {}
    for va,base in ((op["book"],0x1330),(call(sibling,0x127),0x7c0)):
        code = body(va)
        asm = {i-va:(m,arg) for i,n,m,arg in cs.disasm_lite(code,va)}
        check(len(code)==9423 and len(asm)==1780,"book peer")
        selected = {
            0x1bd:("cmp",f"rdx, qword ptr [r12 + {base+16:#x}]"),
            0x1d2:("add",f"rax, qword ptr [r12 + {base+8:#x}]"),
            0xdb4:("movzx",f"esi, byte ptr [r12 + {base+0x3da:#x}]"),
            0x1312:("cmp",f"rbx, qword ptr [r12 + {base+16:#x}]"),
            0x1320:("mov",f"r14, qword ptr [r12 + {base+8:#x}]"),
        }
        check(all(asm[i]==expected for i,expected in selected.items()),"book layout")
        partners[hex(va)] = dict(sha256=sha(code),sites={hex(i):asm[i] for i in selected},
                                 calls=[hex(call(va,i)) for i in (0x1922,0x2095)])
    old = {w["start"]:w for w in json.loads((ROOT/"research/byte-windows/fp-orderbook.json").read_bytes())["windows"]}
    report = dict(sha256=SHA,input_sha256=LIB,stubs_sha256=STUBS,source_sha256=source,
                  sibling=sibling,witness=witness,partners=partners,cursor_callers=CURSORS,cases={})
    unplaced,linked,changes = bytearray(),bytearray(),{}
    for a in (*CURSORS,OP):
        if a in CURSORS:
            check(call(CURSORS[a],0x2a)==a,"cursor caller")
            asm = {i-a:(m,arg) for i,n,m,arg in cs.disasm_lite(body(a),a)}
            offset = 0x4630 if a==0x55e9dd0 else 0x3ac0
            check(asm[0x27]==("cmp",f"r12, qword ptr [rsi + {offset+16:#x}]")
                  and asm[0x44]==("mov",f"r13, qword ptr [rsi + {offset+8:#x}]"),"layout")
            magic = int(asm[0x10][1].split(", ")[1],16)
            check(asm[0x10][0]=="movabs" and asm[0x1d]==("mul","rcx")
                  and asm[0x23]==("shr","r12, 0xb") and asm[0x3a]==("imul","rax, r12, 0x2710")
                  and asm[0x41]==("sub","r15, rax"),"quotient and remainder")
            scale = 1 << 75
            maximum = (1<<64)-1
            check(0 <= maximum*(10000*magic-scale) < scale,"division bound")
            for x in (0,1,9999,10000,10001,maximum-maximum%10000-1,maximum-maximum%10000,maximum):
                quotient = (x*magic)//scale
                check((quotient,x-quotient*10000)==divmod(x,10000),"asset split")
            print(hex(a),"dex",hex(offset),"multiplier",hex(magic),"excess",10000*magic-scale)
        raw,rows,cie,frame,lsda = obj[a]
        dest = op if a==OP else common
        placed = place(a,raw,rows,dest)
        ref = body(a)
        check(placed==ref,"full body")
        f = fdes[a]
        c,fr = bytearray(cie),bytearray(frame)
        struct.pack_into("<i",c,19,0x64efa28-f["cie"]-19)
        struct.pack_into("<Ii",fr,4,f["fde"]+4-f["cie"],a-f["fde"]-8)
        struct.pack_into("<i",fr,17,f["lsda"]-f["fde"]-17)
        check(c==read(".eh_frame",f["cie"],32) and fr==read(".eh_frame",f["fde"],len(fr))
              and lsda==read(".gcc_except_table",f["lsda"],len(lsda)),"unwind")
        for idx in range(len(raw)):
            bad = bytearray(raw)
            bad[idx] ^= 1
            try:
                v = place(a,bad,rows,dest)
            except ValueError:
                continue
            check(v!=ref,"byte mutation")
        for key in dest:
            check(place(a,raw,rows,{**dest,key:dest[key]+8})!=ref,"destination shift")

        bad = dict(dest,book=call(sibling,0x127),flush=call(sibling,0x14b)) if a==OP else dict(dest,dex=dest["books"])
        check(place(a+1,raw,rows,dest)!=ref and place(a,raw,rows,bad)!=ref,"VA, peer or Location alias")
        item = old[a]
        prior = item["prior_candidate"] if item["evidence"]==REL+"/records.json" else item
        check(prior["component"]=="orderbook" and prior["source"]["body_sha256"]==sha(raw)
              and prior["end"]==a+len(raw) and prior["target_body_sha256"]==sha(ref) and prior["relocations"],"baseline")
        src = dict(path=REL+"/placed.bin",encoding="binary",offset=len(linked),body_sha256=sha(placed))
        new = dict(prior,prior_candidate=prior,source=src,evidence=REL+"/records.json",relocations=None,
                   boundary_basis="Complete #115 FDE and Rust 1.95.0 STT_FUNC, RELA placed from independent calls and ELF records")
        check(item in (prior,new),"other placement")
        changes[item["id"]] = new
        diffs = [i for i in range(len(raw)) if raw[i]!=ref[i]]

        report["cases"][hex(a)] = dict(roles=[r[3] for r in (FULL if a==OP else CUR)],
             destinations=dest,relocations=rows,raw_sha256=sha(raw),placed_sha256=sha(placed),
             raw_differences=diffs,offset=len(linked),fde=f,raw_cie=cie.hex(),raw_fde=frame.hex(),lsda=lsda.hex())
        print(hex(a),hex(f["end"]),len(raw)-len(diffs),"->",len(raw),len(dest)+len(raw)+2,"controls",sha(placed))
        print({k:hex(v) for k,v in dest.items()})
        unplaced.extend(raw)
        linked.extend(placed)
    files = {"records.json":(json.dumps(report,indent=2)+chr(10)).encode(),
             "raw.bin":unplaced,"placed.bin":linked}
    for name,b in files.items():
        if args.write:
            (HERE/name).write_bytes(b)
        check((HERE/name).read_bytes()==b,name)
    if args.register:
        check(HERE==ROOT/REL and len(changes)==3,"registration")
        pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())["evidence_sha256"]
        for name in (*files,"verify.py","README.md","offline.log"):
            pins[REL+"/"+name] = sha((HERE/name).read_bytes())
        byte_windows_io.replace_windows(ROOT,changes,evidence_sha256=pins)


if __name__=="__main__":
    main()

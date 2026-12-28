"""Place both quote-off and group cancellation paths in the MIT orderbook rebuild."""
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
SRC = BASE / "lib_jem.rs"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIB = "25a240e6c0b12024dfbc05b6efb9408dd3c6bafdb4bad5dfd4b1a5ee52077bf4"
sys.path.insert(0, str(ROOT / "tools"))
import byte_windows_io
import fde_extents

PAIRS = {0x55c46c0:0x55c7e10, 0x55c49c0:0x55c7b00}
SPEC = [
    (0xc6,4,"dq_search","lookup"), (0x130,4,"6insert","insert"),
    (0x163,4,"9from_iter","collect"), (0x1bc,4,"remove_ref","remove"),
    (0x205,4,"book_quote_cancel","book"), (0x21a,4,"side_quote_cancel","twap"),
    (0x23c,4,"5flush","flush"), (0x263,9,"_rjem_sdallocx","free"),
    (0x281,2,".rodata.","message"), (0x2a9,2,".data.rel.ro.","location"),
    (0x2af,9,"unwrap_failed","unwrap"), (0x2cf,4,"drop_in_place","drop"),
    (0x2e8,9,"_rjem_sdallocx","free"), (0x2f0,4,"_Unwind_Resume","resume"),
    (0x2f6,9,"panic_in_cleanup","panic"),
]


SUPPORT = {0x55c7e10:(0x50d7de0,0x55d6ab0), 0x55c7b00:(0x50d7ca0,0x55d6d60)}
PEER = [
    (0x44,9,"ob_jem_validate","validate"), (0xae,9,"handle_error","error"),
    (0x115,9,"_rjem_malloc","alloc"), (0x169,9,"memcpy","copy"),
    (0x1ed,4,"book_cancel","book"), (0x21b,4,"side_cancel","twap"),
    (0x240,4,"5flush","flush"), (0x27d,9,"_rjem_sdallocx","free"),
    (0x29e,2,".data.rel.ro.","location"), (0x2a4,9,"unwrap_failed","unwrap"),
    (0x2ad,2,".data.rel.ro.","group"), (0x2b3,9,"unwrap_failed","unwrap"),
    (0x2c1,9,"handle_error","error"), (0x2df,4,"drop_in_place","drop"),
    (0x2f3,9,"_rjem_sdallocx","free"), (0x2fb,4,"_Unwind_Resume","resume"),
    (0x301,9,"panic_in_cleanup","panic"),
]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_pair():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        # Give group failure its own source span outside the macro expansion.
        src = SRC.read_text(encoding="utf-8").replace("self.groups.get(group).unwrap()", "group_at(&self.groups, group)")
        src = src.replace("macro_rules! group_cancel {", """
#[inline]
fn group_at(groups: &[Group], id: usize) -> &Group { groups.get(id).unwrap() }
macro_rules! group_cancel {""")
        (p/"lib_jem.rs").write_text(src, encoding="utf-8")
        flags = ["rustc","+1.95.0","--edition=2021","-Copt-level=3",
                 "-Coverflow-checks=yes","-Cembed-bitcode=yes"]
        subprocess.run(flags+["--crate-name","ob_jem","--crate-type=rlib","-Crelocation-model=pie",
                              "-Ccodegen-units=1","lib_jem.rs"], cwd=p, check=True)
        (p/"main.rs").write_text("fn main() {\n    std::hint::black_box(ob_jem::KEEP);\n}\n", encoding="utf-8")
        subprocess.run(flags+["--crate-type=bin","--extern","ob_jem=libob_jem.rlib",
                              "-Clto=thin","-Csave-temps","--emit=obj,link",
                              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all","main.rs"], cwd=p, check=True)
        path, = p.glob("main.ob_jem.*.rcgu.o")
        e = ELFFile(io.BytesIO(path.read_bytes()))
        syms = e.get_section_by_name(".symtab")
        fr = e.get_section_by_name(".eh_frame").data()
        labels = {r["r_offset"]:syms.get_symbol(r["r_info_sym"])
                  for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                  if r["r_info_type"] == 2 and r["r_addend"] == 0}
        out = {}
        for a in (*PAIRS,*SUPPORT):
            sym, = [s for s in syms.iter_symbols() if f"_t{a:x}17h" in s.name
                    and s["st_info"]["type"] == "STT_FUNC"]
            idx = sym["st_shndx"]
            sec = e.get_section(idx)
            check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size == (762 if a in PAIRS else 773), "section")
            rel = e.get_section_by_name(".rela"+sec.name)
            check(rel["sh_info"] == idx, "RELA link")
            rows = []
            for r in rel.iter_relocations():
                s = syms.get_symbol(r["r_info_sym"])
                label = s.name or e.get_section(s["st_shndx"]).name
                rows.append((r["r_offset"],r["r_info_type"],r["r_addend"],label))
                if r["r_offset"] == 0x281:
                    check(e.get_section(s["st_shndx"]).data() == b"quote token is not currently enabled", "message")
            if a in SUPPORT:
                locs = [r[3] for r in rows if r[1]==2]
                check(len(locs)==len(set(locs))==2,"distinct group and book panic locations")
            pc, = [i for i,s in labels.items() if s["st_shndx"] == idx and s["st_value"] == 0]
            ls = e.get_section(labels[pc+9]["st_shndx"])
            check(ls.name == ".gcc_except_table"+sec.name[5:] and ls.data_size == 52, "LSDA")
            c = pc-4-struct.unpack_from("<I",fr,pc-4)[0]
            check(labels[c+19].name == "DW.ref.rust_eh_personality", "personality")
            out[a] = sec.data(), rows, fr[c:c+32], fr[pc-8:pc+76], ls.data()
        return out


def place(a, raw, rows, binding):
    out = bytearray(raw)
    spec = SPEC if len(raw)==762 else PEER
    check(len(raw) in (762,773) and len(rows) == len(spec), "extent")
    for (i, k, add, label), (off, kind, part, role) in zip(rows,spec,strict=True):
        op = {4:b"\xe8", 9:b"\xff\x15", 2:b"\x48\x8d" + (b"\x05" if role=="message" else b"\x3d")}[kind]
        check((i,k,add) == (off,kind,-4) and part in label and raw[i:i+4] == bytes(4)
              and raw[i-len(op):i] == op,"binding")
        struct.pack_into("<i",out,i,binding[role]+add-a-i)
    return bytes(out)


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
    obj = compile_pair()
    check(obj==compile_pair(),"reproducibility")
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
    msg = b"quote token is not currently enabled"
    pool = elf.get_section_by_name(".rodata")
    check(pool.data().count(msg)==1,"unique quote diagnostic")
    asset = json.loads((BASE.parent/"RE-004-node115-token-index-collect/windows.json").read_bytes())
    w, = asset["windows"]
    check(asset["target"]["sha256"]==SHA and w["component"]=="assets"
          and sha(body(w["start"]))==w["target_body_sha256"] and len(body(w["start"]))==398,"asset")
    older = 0x2c53550
    common = dict(lookup=call(older,0xc5),insert=call(older,0x12f),remove=call(older,0x1bb),
                  collect=w["start"],message=pool["sh_addr"]+pool.data().index(msg),
                  free=got(0x635de30),unwrap=got(0x1680c10),panic=got(0x1680cab),resume=resume)
    check(common["message"]==field(older,0x281,"lea") and call(older,0x162)!=common["collect"],"sibling")
    check(len(body(call(older,0x162)))==403,"near twin")
    old = {w["start"]:w for w in json.loads((ROOT/"research/byte-windows/fp-orderbook.json").read_bytes())["windows"]}
    report = dict(sha256=SHA,source_sha256=LIB,sibling=older,roles=[r[3] for r in SPEC],cases={})
    unplaced,linked,changes = bytearray(),bytearray(),{}
    rels = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rels["sh_link"])
    copy, = [x for x,k,y in struct.iter_unpack("<QQq",rels.data())
             if k & 0xffffffff == 6 and symbols.get_symbol(k>>32).name=="memcpy"]
    group = field(0x2c55040,0x256,"lea")
    check(struct.unpack("<QII",read(".data.rel.ro",group+8,16))==(19,119,33)
          and read(".rodata",dyn[group],19)==b"l1/src/spot_meta.rs","spot metadata")
    report.update(peer_roles=[r[3] for r in PEER],group_sibling=0x2c55040)
    bindings = {}
    for peer,(cancel,batch) in SUPPORT.items():
        z = dict(validate=got(0x3c4a580),error=got(0x141e264),alloc=got(0x6355830),copy=copy,
                 book=call(cancel,0x97),twap=call(cancel,0x11d),flush=call(batch,0x26d),
                 drop=call(batch,0x28e),location=field(cancel,0x134,"lea"),group=group)
        z.update({r:common[r] for r in ("free","unwrap","resume","panic")})
        check(z["book"]==call(cancel,0xeb) and z["validate"]==0x2c55040+0x48+
              struct.unpack_from("<i",body(0x2c55040),0x44)[0],"cancel and validation witnesses")
        bindings[peer] = z
    for a,peer in [*PAIRS.items(), *((x,x) for x in SUPPORT)]:
        raw,rows,cie,frame,lsda = obj[a]
        book, = [x for x in (0x58f9f90,0x58fa2a0,0x58fa5b0,0x58fa8c0)
                 if call(x,0x253)==bindings[peer]["book"]]
        twap, = [x for x in (0x5a16b10,0x5a17790) if call(x,0x1bb)==call(bindings[peer]["twap"],0x4e5)]
        check(call(twap,0x1bb)==call(twap,0x50b) and sha(body(twap))==old[twap]["target_body_sha256"],"TWAP")
        loc = bindings[peer]["location"]
        check(struct.unpack("<QII",read(".data.rel.ro",loc+8,16))==(15,19,47)
              and read(".rodata",dyn[loc],15)==b"l1/src/books.rs","Location")
        dest = dict(common,book=book,twap=twap,flush=bindings[peer]["flush"],drop=bindings[peer]["drop"],location=loc)
        check(bindings[peer]["book"]==call(book,0x253)
              and call(bindings[peer]["twap"],0x4e5)==call(twap,0x50b),"external witnesses")
        if a in SUPPORT:
            dest = bindings[peer]
        placed = place(a,raw,rows,dest)
        ref = body(a)
        check(placed==ref,"full body")
        f = fdes[a]
        c,fr = bytearray(cie),bytearray(frame)
        struct.pack_into("<i",c,19,0x64efa28-f["cie"]-19)
        struct.pack_into("<Ii",fr,4,f["fde"]+4-f["cie"],a-f["fde"]-8)
        struct.pack_into("<i",fr,17,f["lsda"]-f["fde"]-17)
        check(c==read(".eh_frame",f["cie"],32) and fr==read(".eh_frame",f["fde"],84)
              and lsda==read(".gcc_except_table",f["lsda"],52),"unwind")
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
        bad = dict(dest,collect=call(older,0x162)) if a in PAIRS else dict(dest,group=dest["location"])
        check(place(a+1,raw,rows,dest)!=ref and place(a,raw,rows,bad)!=ref,"twin, Location alias or VA")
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
        report["cases"][hex(a)] = dict(peer=peer,witnesses=SUPPORT[peer],book_cancel=bindings[peer]["book"],finish=call(twap,0x1bb),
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
        check(HERE==ROOT/REL and len(changes)==4,"registration")
        pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())["evidence_sha256"]
        for name in (*files,"verify.py","README.md","offline.log"):
            pins[REL+"/"+name] = sha((HERE/name).read_bytes())
        byte_windows_io.replace_windows(ROOT,changes,evidence_sha256=pins)


if __name__=="__main__":
    main()

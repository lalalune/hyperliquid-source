"""Static #115 RE-006 slot write with a locked FastMap and two callers."""
import argparse
import hashlib
import io
import json
import os
import re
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
BASE = ROOT/"research/work-items/RE-006-i3915-user-slot-extend"
sys.path.insert(0,str(ROOT/"tools"))
import byte_windows_io
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x58ec480
PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"
PINS = {
    BASE/"Cargo.toml":"ac51d456abf47eecffe07261ad98ba9d69ab3e3011d9494198eb796bb96461a8",
    BASE/"Cargo.lock":"d075401debc0092fcb310b78ce749bd8500eef472f5079474c3228ba7d7604e3",
    BASE.parent/"RE-004-i3908-b11-spendable-freeze-and-collect/harness/one/src/lib.rs":
        "a4a595066fab968d97c2b2f3cd4564dc2b74b7b9ef79c5e5e6829a4fab96f161",
}


def check(ok,why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    vendor = ROOT/"src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0"
    env = dict(os.environ,RUSTFLAGS=f"--remap-path-prefix={vendor}={PREFIX}")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as td:
        p = Path(td)
        (p/"slot.rs").write_bytes((HERE/"slot.rs").read_bytes())
        subprocess.run(["cargo","+1.95.0","build","-j3","--offline","--locked","--release",
                        "-p","hl_i3908_b11_one","--manifest-path",BASE/"Cargo.toml","--target-dir",p],
                       cwd=ROOT,env=env,check=True)
        lib, = p.glob("release/deps/libhl_i3908_b11_one-*.rlib")
        flags = ["rustc","+1.95.0","--edition=2024","-Copt-level=3","-Ccodegen-units=3",
                 "-Coverflow-checks=yes","-Crelocation-model=pie","--extern",
                 "hl_i3908_b11_one="+str(lib),"-L","dependency=release/deps","slot.rs"]
        subprocess.run(flags+["--test","-o","host"],cwd=p,check=True)
        tests = subprocess.check_output(["./host","--test-threads=1"],cwd=p,text=True)
        check("3 passed; 0 failed" in tests,"model tests")
        subprocess.run(flags+["--crate-type=staticlib","-Clto=thin","-Cllvm-args=--threads=3",
                              "-Csave-temps"],cwd=p,check=True)
        def obj(glob):
            path, = p.glob(glob)
            return ELFFile(io.BytesIO(path.read_bytes()))
        e = obj("slot.slot*.rcgu.o")
        lib = obj("slot.hl_i3908_b11_one-*.rcgu.o")
        symbols = e.get_section_by_name(".symtab")
        sym, = symbols.get_symbol_by_name("write_slot")
        sec = e.get_section(sym["st_shndx"])
        check(sym["st_value"]==0 and sym["st_size"]==sec.data_size==109
              and sym["st_info"]["type"]=="STT_FUNC","function")
        rows = []
        for r in e.get_section_by_name(".rela"+sec.name).iter_relocations():
            name = symbols.get_symbol(r["r_info_sym"]).name
            rows.append((r["r_offset"],r["r_info_type"],r["r_addend"],name))
        sy = lib.get_section_by_name(".symtab")
        get, = sy.get_symbol_by_name(rows[0][3])
        helper = lib.get_section(get["st_shndx"]).data()
        check(get["st_value"]==0 and get["st_size"]==len(helper)==319,"get_index_of")
        loc, = sy.get_symbol_by_name(rows[1][3])
        ls = lib.get_section(loc["st_shndx"])
        name_ref, = lib.get_section_by_name(".rela"+ls.name).iter_relocations()
        check((name_ref["r_offset"],name_ref["r_info_type"],name_ref["r_addend"])==(0,1,0),"file field")
        label = sy.get_symbol(name_ref["r_info_sym"])
        pool = lib.get_section(label["st_shndx"]).data()
        start = label["st_value"]
        name = pool[start:start+label["st_size"]-1]
        check(pool[start+len(name)]==0,"filename end")
        check(name==(PREFIX+"/src/map.rs").encode() and ls.data()==struct.pack("<QQII",0,len(name),762,26),
              "compiler Location")
        frame = e.get_section_by_name(".eh_frame").data()
        f, = e.get_section_by_name(".rela.eh_frame").iter_relocations()
        check(f["r_offset"]==32 and f["r_info_type"]==2 and f["r_addend"]==0
              and symbols.get_symbol(f["r_info_sym"])["st_shndx"]==sym["st_shndx"],"unwind")
        return sec.data(),rows,frame,name,ls.data(),helper


def place(raw,rows,dests,start=VA):
    expected = [(11,4,"12get_index_of",b"\xe8"),(93,2,"anon.",b"\x48\x8d\x05"),
                (105,9,"panic_bounds_check",b"\xff\x15")]
    out = bytearray(raw)
    for (i,k,add,name),(off,kind,part,op),dest in zip(rows,expected,dests,strict=True):
        check((i,k,add)==(off,kind,-4) and part in name and raw[i:i+4]==bytes(4)
              and raw[i-len(op):i]==op,"binding")
        struct.pack_into("<i",out,i,dest+add-start-i)
    return bytes(out)


def stable_record(data):
    # Cargo includes the checkout-specific remap argument in symbol hashes.
    result = json.loads(data)
    for r in result["relocations"]:
        name = re.sub(r"\.llvm\.[0-9]+$", "", r[3])
        name = re.sub(r"17h[0-9a-f]{16}E$", "17hE", name)
        r[3] = re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", name)
    return result


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write",action="store_true")
    mode.add_argument("--register",action="store_true")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data)==SHA and all(sha(p.read_bytes())==h for p,h in PINS.items()),"input")
    print("node #115",SHA,"capstone",capstone.__version__,"pyelftools",elftools.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).strip())
    one = build()
    check(one==build(),"second build")
    raw,rows,frame,name,location,helper = one
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]:f for f in fde_extents.eh_frame_records(data)[1]}
    f = fdes[VA]
    check(f["end"]==VA+109 and f["lsda"] is None,"extent")
    def read(section,va,n):
        s = elf.get_section_by_name(section)
        i = va-s["sh_addr"]
        check(0<=i and i+n<=s.data_size,section)
        off = s["sh_offset"]+i
        return data[off:off+n]
    def body(a):
        return read(".text",a,fdes[a]["end"]-a)
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    def field(a,offset,mnemonic):
        b = body(a)
        ins = {i+n-a-4:(m,arg,n) for i,n,m,arg in cs.disasm_lite(b,a)}
        op,arg,n = ins[offset]
        check(op==mnemonic and (n==5 or "rip" in arg),"xref")
        return a+offset+4+struct.unpack_from("<i",b,offset)[0]
    for caller in [0x55556a0,0x55581e0]:
        check(field(caller,0x1ae5,"call")==VA,"slot setter")
    witness = 0x5b6d8f0
    dests = [field(witness,0x9f,"call"),field(witness,0x1af,"lea"),field(witness,0x1bb,"call")]
    lookup,loc,got = dests
    previous = json.loads((BASE.parent/"RE-006-i3915-children/windows.json").read_bytes())
    proof, = [x for x in previous["results"] if x["entry"]["start"]==lookup]
    check(proof["raw_sha256"]==sha(helper) and proof["placed_sha256"]==sha(body(lookup)),
          "prior index comparison")
    dyn = {x:y for x,k,y in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()) if k==8}
    check(read(".rodata",dyn[loc],len(name)+1)==name+b"\0" and
          read(".data.rel.ro",loc+8,16)==location[8:] and dyn[got]==0x1680cbf,"Location and panic")
    check(len(frame)==72 and frame[68:]==bytes(4) and read(".eh_frame",f["cie"],24)==frame[:24],"CIE")
    compact = bytearray(frame[24:68])
    check(struct.unpack_from("<I",compact)[0]==44,"object FDE")
    struct.pack_into("<IIi",compact,0,40,f["fde"]+4-f["cie"],VA-f["fde"]-8)
    check(compact==read(".eh_frame",f["fde"],44),"FDE after removing trailing zeros")
    placed = place(raw,rows,dests)
    target = body(VA)
    check(placed==target,"placement")
    for i in range(len(raw)):
        corrupt = bytearray(raw)
        corrupt[i] ^= 1
        try:
            result = place(corrupt,rows,dests)
        except ValueError:
            continue
        check(result!=target,"mutation")
    for i in range(3):
        bad = dests.copy()
        bad[i] += 8
        check(place(raw,rows,bad)!=target,"field")
    check(place(raw,rows,dests,VA+1)!=target,"shift")
    diffs = [i for i in range(len(target)) if raw[i]!=target[i]]
    report = dict(target=SHA,source=sha((HERE/"slot.rs").read_bytes()),fde=f,raw_unwind=frame.hex(),
                  relocations=rows,raw=sha(raw),placed=sha(placed),raw_differences=diffs,witness=witness,
                  destinations=dests,helper_raw=sha(helper),panic=dyn[got],location=location.hex(),file=dyn[loc])
    print("two builds, three tests each, 113 controls",hex(VA),109-len(diffs),"-> 109",sha(placed))
    print("witness",hex(witness),"lookup Location GOT",*map(hex,dests))
    files = {"records.json":(json.dumps(report,indent=2)+chr(10)).encode(),
             "raw.bin":raw,"placed.bin":placed}
    for file,b in files.items():
        if args.write:
            (HERE/file).write_bytes(b)
        saved = (HERE/file).read_bytes()
        if file=="records.json":
            check(stable_record(saved)==stable_record(b),file)
        else:
            check(saved==b,file)
    registry = json.loads((ROOT/"research/byte-windows/fp-orderbook.json").read_bytes())
    item, = [w for w in registry["windows"] if w["start"]==VA]
    prior = item["prior_candidate"] if item["evidence"]==REL+"/records.json" else item
    check(prior["component"]=="orderbook" and prior["source"]["body_sha256"]==sha(raw)
          and prior["end"]==VA+109 and prior["target_body_sha256"]==sha(target) and prior["relocations"],"prior")
    src = dict(path=REL+"/placed.bin",encoding="binary",offset=0,body_sha256=sha(placed))
    new = dict(prior,prior_candidate=prior,source=src,evidence=REL+"/records.json",relocations=None,
               boundary_basis="Complete #115 FDE and Rust 1.95.0 STT_FUNC, fields resolved via 0x5b6d8f0")
    check(item in (prior,new),"other placement")
    if args.register:
        check(HERE==ROOT/REL,"packet path")
        pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())["evidence_sha256"]
        for file in (*files,"slot.rs","verify.py","README.md","offline.log"):
            pins[REL+"/"+file] = sha((HERE/file).read_bytes())
        byte_windows_io.replace_windows(ROOT,{item["id"]:new},evidence_sha256=pins)


if __name__=="__main__":
    main()

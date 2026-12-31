# SPDX-License-Identifier: MIT
"""Run with python3 -B at repository root. No captured execution."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import sys
import tempfile

import capstone as cs

if not __debug__:
    raise SystemExit("assertions required")
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
W = Path("work/i3924-pair-a")
NODE = Path("artifacts/node/115/hl-node")
DRIVER = Path("research/work-items/RE-001-node115-l1map-payload-inserts/driver.rs")
PRIOR = P.parent / "RE-010-node115-m-action-dispatch-a"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x4ddd750
# Order in the Rust object. These are observed #115 destinations, not predictions.
EDGES = [
    ("11tree_remove", 0x51d7a30), ("16binary_search_by", 0x57f6200),
    ("9from_iter", 0x5b7cf50), ("10dying_next", 0x51dcf80),
    ("_rjem_sdallocx", 0x64df4a0), ("10dying_next", 0x51dcf80),
    ("9wrap_copy", 0x580fcf0), ("_rjem_sdallocx", 0x64df4a0),
    ("_Unwind_Resume", 0x63f0a50)]
# readelf -wf offsets relative to .eh_frame and complete lengths.
FRAMES = {BASE:(0x653850,823), 0x560d4f0:(0x6b8500,860), 0x560d850:(0x6b8554,860),
          0x2c76380:(0x4e7258,860), 0x51d7a30:(0x6874a4,501),
          0x57f6200:(0x2f00b8,509), 0x580fcf0:(0x2f2f20,758),
          0x51dcf80:(0x687bc0,938), 0x5b7cf50:(0x719c9c,705)}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
os.environ.update(LC_ALL="C", TMPDIR=str(W.resolve()), CARGO_NET_OFFLINE="true")
W.mkdir(parents=True, exist_ok=True)
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(*args):
    return sp.check_output(args, text=True)

def sections(path):
    return {name:tuple(int(x,16) for x in (addr,off,size)) for name,addr,off,size in
            re.findall(r'\[\s*\d+\]\s+(\S+)\s+\S+\s+(\w+)\s+(\w+)\s+(\w+)', run("readelf","-WS",path))}

def disp(b, i):
    return struct.unpack_from("<i", b, i)[0]

def decode(b, va):
    ins = {x.address:x for x in md.disasm(b,va)}
    assert sum(x.size for x in ins.values()) == len(b)
    for x in ins.values():
        if x.mnemonic.startswith("j"):
            assert int(x.op_str,16) in ins
    return ins

def target():
    sec = sections(NODE)
    frames, bodies = {}, {}
    with NODE.open("rb") as f:
        assert hashlib.file_digest(f,"sha256").hexdigest() == DIGEST
        def read(s, va, n):
            addr,off,size = sec[s]
            assert 0 <= va-addr <= size-n
            f.seek(off+va-addr)
            return f.read(n)
        for va,(offset,n) in FRAMES.items():
            loc = sec[".eh_frame"][0]+offset
            h = read(".eh_frame",loc,21)
            cie = loc+4-disp(h,4)
            # Both target CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4 for the PC.
            assert cie-sec[".eh_frame"][0] in (0,0x39672c)
            c = read(".eh_frame",cie,32)
            assert (c[9:11]==b"zR" and c[16]==27) or (c[9:13]==b"zPLR" and c[23:25]==b"\x1b\x1b")
            assert (loc+8+disp(h,8),disp(h,12)) == (va,n)
            b = bodies[va] = read(".text",va,n)
            frames[hex(va)] = dict(fde=hex(loc),size=n,sha256=sha(b),header=h.hex())
            if va == BASE:
                assert h[16] == 4 and disp(h,0)==80
                fde = read(".eh_frame",loc,84)
                lsda = read(".gcc_except_table",loc+17+disp(h,17),40)
        assert read(".plt",0x63f0a50,6).hex()=="ff2522d70f00"
        for name,slot in [(".rela.dyn",0x64df4a0),(".rela.plt",0x64ee178)]:
            a,_,n = sec[name]
            matches = [(info,add) for va,info,add in struct.iter_unpack("<QQq",read(name,a,n)) if va==slot]
            assert matches == ([(8,0x635de30)] if name==".rela.dyn" else [((6<<32)|7,0)])
        assert re.search(r'\s6:.*_Unwind_Resume@',run("readelf","-W","--dyn-syms",NODE))
    return frames,bodies,lsda,fde

def callers(bodies):
    records = json.loads((PRIOR/"records.json").read_text())
    result = {}
    for row in json.loads((PRIOR/"candidate.json").read_text())["windows"]:
        va = row["start"]
        b = bodies[va]
        s = bytes.fromhex(Path(row["source"]["path"]).read_text())
        assert len(s)==len(b) and sha(s)==row["source"]["body_sha256"]
        props = {0x2c76380:(records,0x2dcd870,0x3f88),
                 0x560d850:(records["timed"],BASE,0x3f88),
                 0x560d4f0:(records["recording"],BASE,0x4af8)}
        meta,dest,field = props[va]
        rs = meta["relocations"]
        assert len(rs)==10
        mask = {i for r in rs for i in range(r["offset"],r["offset"]+4)}
        diff = [i for i in range(len(b)) if s[i]!=b[i]]
        assert set(diff)<=mask and len(mask)==40
        ins = decode(b,va)
        assert ins[va+0x21].mnemonic=="je" and ins[va+0x21].op_str==hex(va+0x86)
        assert ins[va+0x86].op_str==f"r15, {field:#x}"
        assert ins[va+0x93].mnemonic=="call" and ins[va+0x93].op_str==hex(dest)
        assert any(r["offset"]==0x94 and "erase" in r["symbol"] for r in rs)
        result[hex(va)] = dict(site=hex(va+0x93),bytes=b[0x86:0x98].hex(),
                               erase=hex(dest),raw_equal=len(b)-len(diff),outside_diff=0)
    assert len(result)==3
    return result

def build(out, units):
    out.mkdir()
    common = ["rustc","+1.95.0","--target=x86_64-unknown-linux-gnu","-Copt-level=3",
              "-Crelocation-model=pie","-Coverflow-checks=on",f"-Ccodegen-units={units}",
              "--out-dir",out,"-Csymbol-mangling-version=v0","--edition=2024","--crate-type=lib"]
    sp.run(common+["--crate-name=rows","-Clinker-plugin-lto",P/"rows.rs"],check=True)
    sp.run(common+["-Cllvm-args=-inline-threshold=275","-Cllvm-args=-import-instr-limit=100",
                   "-Csave-temps","--extern",f"rows={out}/librows.rlib",DRIVER],check=True)
    syms = {}
    for obj in out.glob("driver.*.o"):
        for line in run("readelf","-Ws",obj).splitlines():
            x = line.split()
            if len(x)==8 and x[3]=="FUNC" and x[6].isdigit() and int(x[1],16)==0:
                syms[x[7]] = obj,int(x[2]),int(x[6])
    [sym] = [x for x in syms if "4rows5erase" in x and "binary_search" not in x]
    def extract(name):
        obj,n,idx = syms[name]
        sec = sections(obj)
        raw = obj.read_bytes()
        def get(section):
            _,off,size = sec[section]
            return raw[off:off+size]
        # Aliased search symbols can share a section.
        title = re.search(r'\[\s*%d\]\s+(\.text\.\S+)'%idx,run("readelf","-WS",obj))[1]
        b = get(title)
        assert len(b)==n
        data = run("readelf","-Wr",obj).split("'.rela"+title+"'")[1].split("\n\n")[0]
        rs = []
        for line in data.splitlines()[2:]:
            off,_,kind,_,label,sign,add = line.split()
            assert sign=="-" and add=="4" and kind in ("R_X86_64_PLT32","R_X86_64_GOTPCREL","R_X86_64_PC32")
            i = int(off,16)
            assert b[i:i+4]==bytes(4)
            rs.append(dict(offset=i,kind=kind,symbol=label,addend=-4))
        assert len(rs)*24==sec[".rela"+title][2]
        return b,rs
    b,rs = extract(sym)
    obj = syms[sym][0]
    _,off,n = sections(obj)[".gcc_except_table."+sym]
    helpers = {r["symbol"]:extract(r["symbol"]) for r in rs if r["symbol"] in syms}
    # Locate this function's FDE by the compiler's two PC32 relocations.
    unwind = run("readelf","-Wr",obj).split("'.rela.eh_frame'")[1].split("\n\n")[0]
    def field(section):
        [at] = [int(x.split()[0],16) for x in unwind.splitlines()
                if x.endswith(" "+section+sym+" + 0") and "R_X86_64_PC32" in x]
        return at
    pc = field(".text.")
    assert field(".gcc_except_table.")==pc+9
    start = sections(obj)[".eh_frame"][1]+pc-8
    raw = obj.read_bytes()
    fde = raw[start:start+4+disp(raw,start)]
    return sym,b,rs,raw[off:off+n],helpers,fde

def compare(src, rs, tgt):
    assert len(src)==len(tgt)==823 and len(rs)==len(EDGES)
    masked = set()
    for r,(name,va) in zip(rs,EDGES):
        i = r["offset"]
        assert name in r["symbol"]
        assert r["kind"] == ("R_X86_64_GOTPCREL" if va==0x64df4a0 else "R_X86_64_PLT32")
        assert BASE+i+4+disp(tgt,i)==va
        masked.update(range(i,i+4))
    diff = [i for i in range(len(src)) if src[i]!=tgt[i]]
    assert len(masked)==36 and set(diff)<=masked
    return diff

def main():
    print(P.name,"node115",DIGEST,flush=True)
    print(sys.version.split()[0],"capstone",cs.__version__,run("readelf","--version").splitlines()[0])
    print(run("rustc","+1.95.0","-vV").strip(),flush=True)
    frames,bodies,lsda,fde = target()
    parents = callers(bodies)
    print("prior display and xrefs",parents,flush=True)
    with tempfile.TemporaryDirectory(dir=W) as tmp:
        t = Path(tmp)
        first = build(t/"first",8)
        assert first==build(t/"second",8)
        sym,b,rs,table,helpers,cf = first
        assert table==lsda
        assert cf[:4]+cf[12:17]+cf[21:]==fde[:4]+fde[12:17]+fde[21:]
        _,control,cr,_,_,_ = build(t/"control",16)
        assert len(control)==807
        sp.run(["rustc","+1.95.0","--edition=2024","--test",P/"rows.rs","-o",t/"tests"],check=True)
        sp.run([t/"tests","--test-threads=1"],check=True)
    tgt = bodies[BASE]
    ins = decode(tgt,BASE)
    decode(b,BASE)
    assert ins[0x4ddd984].op_str=="r13"
    diff = compare(b,rs,tgt)
    assert len(diff)==30
    for i in range(len(tgt)):
        bad = bytearray(tgt)
        bad[i] ^= 1
        try:
            compare(b,rs,bad)
        except AssertionError:
            continue
        raise ValueError(f"missed target mutation {i}")
    for bad in (tgt[:-1],tgt+b'\0',tgt[:0x3a]+struct.pack("<i",0x57f6200-BASE-0x3e)+tgt[0x3e:]):
        try:
            compare(b,rs,bad)
        except AssertionError:
            continue
        raise ValueError("missed extent or destination change")
    support = {}
    for r,(_,va) in zip(rs,EDGES):
        i = r["offset"]
        r.update(destination=hex(va),target_bytes=tgt[i:i+4].hex())
        if va in bodies:
            h,rel = helpers[r["symbol"]]
            original = bodies[va]
            mask = {j for x in rel for j in range(x["offset"],x["offset"]+4)}
            mismatch = None if len(h)!=len(original) else sum(
                h[j]!=original[j] for j in range(len(h)) if j not in mask)
            support[hex(va)] = dict(size=len(h),sha256=sha(h),fields=sorted(x["offset"] for x in rel),
                                    outside_diff=mismatch)
    record = dict(node115=DIGEST,frames=frames,callers=parents,source=sym,source_sha256=sha(b),
                  source_fde=cf.hex(),target_fde=fde.hex(),
                  source_hex=b.hex(),target_hex=tgt.hex(),lsda_hex=lsda.hex(),relocations=rs,
                  raw_differences=diff,windows=1,raw_equal=823-len(diff),outside_equal=787,
                  outside_total=787,qualified=1,support=support,control16=dict(size=len(control),
                  sha256=sha(control),source_hex=control.hex(),relocations=cr))
    print("support (no credit)",support)
    print("two builds agree; control 807 vs 823; 793/823 raw; 787/787 outside 9 fields; FDE program equal; LSDA 40/40")
    print("rejected 823 bit flips, truncation, extension, valid FDE call swap")
    outputs = {"records.json":json.dumps(record,indent=2, sort_keys=True)+"\n",
               "target.tsv":"".join(f"{a:#x}\t{x.bytes.hex()}\t{x.mnemonic} {x.op_str}\n" for a,x in ins.items())}
    for name,data in outputs.items():
        if sys.argv[1:]==["--record"]:
            (P/name).write_text(data)
        assert (P/name).read_text()==data
        print(sha(data.encode()),name)

if __name__=="__main__":
    main()

"""Static #115 operand closure and synthetic Rust-only differential."""
from collections import Counter
from pathlib import Path
import json
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(here.parent/"perp-wire-grid"))
from check import elf, assets, md

offsets = [120,162,170,190]
places = [0x64e4e88,0x451210,0x450170,0x4599a0]
targets = [0x276d0f0,0x5b00f70]
top = 2**64-1


def build(tmp):
    flags = ["rustc","-O","--edition=2024","-Coverflow-checks=yes","--crate-type=rlib",
             "--emit=obj,link","gate.rs"]
    print(*flags)
    src = (here/"gate.rs").read_bytes()
    (tmp/"gate.rs").write_bytes(src)
    builds = []
    for _ in range(2):
        sp.run(flags,cwd=tmp,check=True)
        builds.append([elf.sha((tmp/n).read_bytes()) for n in ("gate.o","libgate.rlib")])
    assert builds[0]==builds[1]
    print("two equal builds, object",builds[0][0])
    obj = (tmp/"gate.o").read_bytes()
    for arg in ["-r","-t"]:
        lines = sp.check_output(["objdump",arg,"gate.o"],cwd=tmp,text=True)
        print(lines.strip())
        if arg=="-r":
            rows = [l.split() for l in lines.splitlines() if "R_X86_64_" in l][:4]
            assert [int(r[0],16) for r in rows]==offsets
            assert [r[1] for r in rows]==["R_X86_64_GOTPCREL"]+["R_X86_64_PC32"]*3
            assert [r[2] for r in rows]==[s+"-0x0000000000000004" for s in
                                          ["tier",".LCPI0_0",".LCPI0_1",".LCPI0_2"]]
        else:
            labels = [l.split() for l in lines.splitlines() if ".LCPI" in l]
            assert [(int(l[0],16),l[2],l[-1]) for l in labels]==[
                (0,".rodata.cst16",".LCPI0_0"),(16,".rodata.cst16",".LCPI0_1"),
                (0,".rodata.cst8",".LCPI0_2")]
    assert len(elf.section(obj,".rela.text.gate"))==4*24
    raw = elf.section(obj,".text.gate")
    assert len(raw)==223 and all(raw[o:o+4]==bytes(4) for o in offsets)
    assert raw.hex()+"\n"==(here/"gate.hex").read_text()
    data = elf.section(obj,".rodata.cst16")
    constants = [data[:16],data[16:],elf.section(obj,".rodata.cst8")]
    assert list(map(len,constants))==[16,16,8]
    assert struct.unpack("<d",constants[-1])==(1e6,)
    for a,c in zip(places[1:],constants):
        print(hex(a),c.hex())
        assert elf.read(a,len(c))==c
    return raw, constants


def place(raw,v,dests):
    result = bytearray(raw)
    for o,d in zip(offsets,dests,strict=True):
        struct.pack_into("<i",result,o,d-v-o-4)
    return result


def compare(raw):
    assert elf.rel[places[0]]==0x3d19870 and 0x3d19870 in elf.ends
    candidates = json.loads((here/"placements.json").read_text())
    assert [int(r["va"],16) for r in candidates]==targets
    for v in targets:
        assert elf.ends[v]==v+223
        data = elf.read(v,223)
        print("target",hex(v),data.hex())
        assert place(raw,v,places)==data
        for i in range(223):
            bad = bytearray(raw)
            bad[i] ^= 1
            # Reject changed addends before relocation.
            assert any(bad[o:o+4]!=bytes(4) for o in offsets) or place(bad,v,places)!=data
        for i in range(4):
            bad = places.copy()
            bad[i] += 1
            assert place(raw,v,bad)!=data
        diff = [i for i in range(len(raw)) if raw[i]!=data[i]]
        entry = candidates[targets.index(v)]
        assert entry["source_sha256"]==elf.sha(raw) and entry["target_body_sha256"]==elf.sha(data)
        assert entry["raw_differences"]==diff and entry["raw_equal"]==len(raw)-len(diff)
        assert entry["relocations"]==[[o,hex(d)] for o,d in zip(offsets,places)]
        print(json.dumps(dict(target_sha256=elf.sha(elf.target),va=hex(v),size=223,
            label="assets perpetual order notional gate",dependency=None,kind="first-party rebuild",
            source_sha256=elf.sha(raw),rust_sha256=elf.sha((here/"gate.rs").read_bytes()),
            section=".text.gate",offset=0,compiler_hex=raw.hex(),target_body_sha256=elf.sha(data),
            raw_equal=223-len(diff),raw_differences=diff,placed_differences=0,
            relocations=list(zip(offsets,map(hex,places))),tier_callee="0x3d19870",
            mutations_rejected=227)))
    for start,load,relative,call,dest in [
        (0x28946b0,0x2894c90,0x2894ca3,0x2894d54,targets[0]),
        (0x517a670,0x517ac5a,0x517ac6d,0x517ad1b,targets[1]),
        (0x517b760,0x517bd4a,0x517bd5d,0x517be0b,targets[1])]:
        body = elf.read(start,elf.ends[start]-start)
        code = {i.address:i for i in md.disasm(body,start)}
        assert sum(i.size for i in code.values())==len(body)
        for pc,callee in [(relative,0x2891e00 if dest==targets[0] else 0x5a00e70),(call,dest)]:
            ins=code[pc]
            assert (ins.mnemonic,ins.op_str)==("call",hex(callee))
            print("edge",hex(start),hex(pc),ins.bytes.hex(),hex(callee))
        assert load+8+struct.unpack_from("<i",code[load].bytes,4)[0]==0x4593e0
        assert elf.read(0x4593e0,8)==struct.pack("<d",0.1)
        print("caller",hex(start),hex(elf.ends[start]),elf.sha(body),hex(load),body[load-start:call-start+5].hex())


def linked(tmp,raw,constants):
    args = ["cargo","build","--locked","--offline","--quiet","--manifest-path",
            str(assets/"Cargo.toml"),"--target-dir",str(tmp/"target")]
    lib = tmp/"target/debug"
    exe = tmp/"run"
    for cmd in [args,["rustc","-O","--edition=2024","--extern",f"gate={tmp}/libgate.rlib",
                     "--extern",f"node115_assets={lib}/libnode115_assets.rlib","-L",f"dependency={lib}/deps",
                     str(here/"run.rs"),"-o",str(exe)]]:
        print(" ".join(cmd).replace(str(tmp),"TMP"))
        sp.run(cmd,check=True)
    binary = exe.read_bytes()
    def read(a,n):
        s, = [s for s in elf.sections(binary) if s["flags"]&2 and s["type"]!=8 and
              s["address"]<=a and a+n<=s["address"]+s["size"]]
        pos = s["offset"]+a-s["address"]
        return binary[pos:pos+n]
    syms = {r[3]: (int(r[0],16),int(r[1],16)) for line in sp.check_output(
        ["nm","-S",exe],text=True).splitlines() if len(r:=line.split())==4 and r[3] in ("gate","tier")}
    v,n = syms["gate"]
    code = read(v,n)
    dests = [v+o+4+struct.unpack_from("<i",code,o)[0] for o in offsets]
    assert code==place(raw,v,dests)
    rel = {a:x for a,t,x in struct.iter_unpack("<QQq",elf.section(binary,".rela.dyn")) if t==8}
    assert rel[dests[0]]==syms["tier"][0]
    for a,c in zip(dests[1:],constants):
        assert read(a,len(c))==c
    print("linked",syms,dests,elf.sha(code))
    return exe


def expected(w,e,l,cap):
    if w*l*10>top:
        out = "0 6d"
    elif e*l>min(cap,2**63-2):
        out = "1 6c "+struct.pack(">d",float(cap)/1e6).hex()
    else:
        out = "1 1a2"
    return f"{w} {e} {l} {out}"


def fixtures():
    for lots in [1,2,3,10,2**32-1,2**32,top]:
        for cap in [0,1,10**6+1,2**53+3,2**63-1,top]:
            for edge in [top//10,cap,2**63-2,top]:
                for x in [edge//lots+k for k in (-1,0,1) if 0<=edge//lots+k<=top]:
                    for w,e in [(0,x),(x,0),(x,x)]:
                        yield [255,cap,w,e,lots],expected(w,e,lots,cap)
    for d in range(7):
        def tick(p):
            return 10**min(6-d,max(0,len(str(p))-5))
        for trigger in [1,5,99999,100000,100001,100010,999999,10**6,10**9,10**12,10**15,10**15+1]:
            if trigger>top//10**(2+d):
                continue
            for side in [0,1,2]:
                shifted = trigger*(0.9 if side else 1.1)
                a,b = shifted.as_integer_ratio()
                px = max(1,(2*a+b)//(2*b))
                bound = max(1,px-px%tick(px)+(tick(px) if side else 0))
                for limit in [1,trigger]:
                    for oracle in [1,trigger*2]:
                        w = max(limit,trigger,oracle)
                        e = limit if side==2 else max(limit,bound)
                        for lots in [0,1,99999]:
                            for cap in [0,e*lots,min(top,e*lots+1)]:
                                if cap>top:
                                    continue
                                row = [d,cap,limit*10**(2+d),lots*10**(8-d),trigger*10**(2+d),oracle,side]
                                bad = trigger>10**15 or trigger%tick(trigger)
                                yield row,"trigger" if bad else "skip" if not lots else expected(w,e,lots,cap)


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="work") as td:
        tmp = Path(td)
        raw,constants = build(tmp)
        compare(raw)
        exe = linked(tmp,raw,constants)
        rows = list(fixtures())
        data = "".join(" ".join(map(str,row))+"\n" for row,_ in rows)
        out = sp.check_output([exe],input=data,text=True)
        for (row,want),got in zip(rows,out.splitlines(),strict=True):
            assert want==got,(row,want,got)
        print("cases",len(rows),"direct",sum(r[0]==255 for r,_ in rows),
              Counter(s.split()[4] if " " in s else s for _,s in rows))
        print("input/output",elf.sha(data.encode()),elf.sha(out.encode()))
        print("portable source",elf.sha((assets/"src/perp_notional.rs").read_bytes()))

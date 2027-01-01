"""#3929, static node 115 VoteGlobalAction SetBole and GasAuctionChange visitors."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-set-bole-content-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind


def build(path, units):
    import os
    require(not path.exists(), "use a fresh target directory")
    env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2", "--release",
                    "--manifest-path", str(HERE / "probe/Cargo.toml"), "--", f"-Ccodegen-units={units}",
                    "-Cllvm-args=-import-instr-limit=38"],
                   env=env, check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("bole_probe-*.bole_probe.*.rcgu.o")):
        data = obj.read_bytes()
        for sym, code, rels in reader.Object(data).functions():
            yield sym, code, rels, data


def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]


FORMAT = 0x44f07a
NAME = 0x7db279
PARAMS, EMPTY = 0x7db576, 0x646fb38
NEWTYPE = 0x6472af8
STR, UNIT = 0x646fb08,0x646fad8
DROP = 0x3b62630
def rel(body, q, va):
    return va + q + 4 + struct.unpack_from("<i", body, q)[0]


def paths(t, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def code(f):
        return t.read(f,t.fde[f]-f)

    def call(f, at, dest):
        require((at,5,"call",hex(dest)) in md.disasm_lite(code(f),f) and dest in t.fde, "caller")
        return [hex(f),hex(at),hex(dest),t.read(at,5).hex()]

    def ref(at,to):
        require(t.read(at,2)==b"\x48\x8d" or t.read(at,2)==b"\x4c\x8d", "lea")
        require(rel(t.read(at,7),3,at)==to,"table reference")

    def word(ptr, name):
        require(t.rela[ptr][:2]==(8,0) and t.read(t.rela[ptr][2],len(name))==name
                and int.from_bytes(t.read(ptr+8,8),"little")==len(name),"name")


    if start in (0x4684850,0x46849b0):
        word(0x6491fa8+30*16,b"F")
        word(0x6491f88,b"D")
        word(0x6491f98,b"E")
        if start == 0x4684850:
            table,branch = 0x7d45cc,0x46862b6
            ref(0x4684d31,table)
            ref(0x468f7bb,0x6491fa8)
            ref(0x3946b34,0x6491f88)
            route = [(0x4684ce0,0x4684cf3,0x3944f40),(0x3944f40,0x3944f8e,0x468f3a0),
                     (0x4684ce0,0x46862dd,0x3aabc20),(0x3aabc20,0x3aabd5d,0x3984db0),
                     (0x3984db0,0x3984f6b,start)]
            tests = [(0x3946b22,"83f8440f84e200000083f8450f84d1000000"),
                     (0x3946c05,"41b4014531edeb064531e44531ed")]
        else:
            table,branch = 0x7d4b24,0x468aaa3
            ref(0x46895ec,table)
            ref(0x468ffe6,0x6491fa8)
            ref(0x394bbd4,0x6491f88)
            route = [(0x4689590,0x46895a3,0x3941840),(0x3941840,0x394188e,0x468fbd0),
                     (0x4689590,0x468aaca,0x3aa99d0),(0x3aa99d0,0x3aa9b09,0x397b4b0),
                     (0x397b4b0,0x397b66c,start)]
            tests = [(0x394bc60,"83f844750431c0eb0783f845750db001")]
        require(table+struct.unpack("<i",t.read(table+30*4,4))[0]==branch,"F branch")
        block = t.read(branch,route[2][1]+5-branch)
        require(all(op.startswith("mov") or op=="lea" for _,_,op,_ in
                md.disasm_lite(block[:-5],branch)) and block[-13:-8]==bytes.fromhex("ba02000000"),"tuple")
        for at,raw in tests:
            require(t.read(at,len(raw)//2).hex()==raw,"D=0 E=1")
        return dict(tags=["D","E"],entry=hex(branch),block=block.hex(),
                    tests=tests,calls=[call(*e) for e in route])

    word(0x6491fa8+77*16,b"DD")
    tags = "e r b btp P Ps mu f t dp du pmv pma pmu rl mbs adl ri".split()
    for i,tag in enumerate(tags):
        word(0x6491878+16*i,tag.encode())
    if start == 0x46805a0:
        table, dispatch = 0x7d4b24, 0x468990c
        ref(0x46895ec,table)
        ref(0x468ffe6,0x6491fa8)
        ref(0x46832d3,0x6491878)
        route = [(0x4689590,0x46895a3,0x3941840),(0x3941840,0x394188e,0x468fbd0),
                 (0x4689590,0x468992e,0x3b29b80),(0x3b29b80,0x3b29b90,0x397e390),
                 (0x397e390,0x397e54c,start),(0x394c9e0,0x394ca2e,0x46831b0)]
    else:
        table, dispatch = 0x7d45cc, 0x4685093
        ref(0x4684d31,table)
        ref(0x468f7bb,0x6491fa8)
        ref(0x46830fc,0x6491878)
        route = [(0x4684ce0,0x4684cf3,0x3944f40),(0x3944f40,0x3944f8e,0x468f3a0),
                 (0x4684ce0,0x46850b7,0x3b280a0),(0x3b280a0,0x3b280b0,0x39741c0),
                 (0x39741c0,0x397437b,start),(0x39467f0,0x394685b,0x4682fd0)]
    branch = table+struct.unpack("<i",t.read(table+77*4,4))[0]
    require(branch==dispatch,"DD branch")
    block = t.read(branch,route[2][1]+5-branch)
    require(all(op.startswith("mov") or op=="lea" for _,_,op,_ in
            md.disasm_lite(block[:-5],branch)), "dispatch")
    edges = [call(*e) for e in route]
    return dict(tags=tags,entry=hex(branch),block=block.hex(),calls=edges)


def field_names(t,objs,symbol,dest):
    names = STRUCTS[dest].split()
    (obj,i,v,size), = [(o,i,v,z) for o in objs for n,_,i,v,z in o.syms if n==symbol and i]
    off = obj.sh[i][4]+v
    if symbol.startswith(".data.rel.ro."):
        require(v == size == 0, "field section")
        size = obj.sh[i][5]
    require(size==16*len(names) and obj.b[off:off+size]==t.read(dest,size),"fields")
    for index,(name,(q,k,a,s)) in enumerate(zip(names,obj.rela[i],strict=True)):
        require((q,k)==(index*16,1) and t.rela[dest+q][:2]==(8,0),"field key")
        key,kind,section,pos,length = obj.syms[s]
        if kind == 3:
            require(section and 0<=a<=obj.sh[section][5]-len(name),"local string bounds")
            loc = obj.sh[section][4]+a
            raw = obj.b[loc:loc+len(name)]
        else:
            require(a==0,"named string addend")
            (raw,) = [o.b[o.sh[j][4]+p:o.sh[j][4]+p+n] for o in objs
                      for label,_,j,p,n in o.syms if key==label and j]
        require(int.from_bytes(t.read(dest+q+8,8),"little")==len(raw)
                and raw==t.read(t.rela[dest+q][-1],len(raw))==name.encode(),"key")
    return names


def data_ref(t, objs, symbol, dest):
    (obj,sec,pos,size), = [(o,i,v,z) for o in objs for n,_,i,v,z in o.syms if n==symbol and i]
    off = obj.sh[sec][4]+pos
    raw = obj.b[off:off+size]
    require(raw == t.read(dest,size) and size == {FORMAT:30,PARAMS:22,EMPTY:32,NAME:11,NEWTYPE:16,STR:32,UNIT:32}[dest],
            "constant bytes")
    if dest in (STR,UNIT,EMPTY,NEWTYPE):
        (q,k,a,s), = obj.rela[sec]
        require((q,k,a) == (0 if dest==NEWTYPE else 24,1,0), "nested field")
        target = {NEWTYPE:0x7ae6b5,STR:0x5c4f180,UNIT:0x38db7a0,EMPTY:0x38dbd40}[dest]
        require(t.rela[dest+q]==(8,0,target),"relative pointer")
        sym = obj.syms[s][0]
        if dest == NEWTYPE:
            (_,b), = [(o,o.b[o.sh[i][4]+v:o.sh[i][4]+v+z]) for o in objs
                      for n,_,i,v,z in o.syms if n==sym and i]
            require(b==t.read(target,15)==b"newtype variant", "expected")
        else:
            require("Expected" in sym and target in t.fde,"formatter")
        return dict(data=raw.hex(),pointer=hex(target))
    if dest==PARAMS:
        require(raw==b"GasAuctionChangeParams","payload")
    if dest==NAME:
        require(raw==b"Unvalidated","newtype name")
    return dict(data=raw.hex())


def jumps(t,obj,sym,name,dest,va):
    sec, = [i for n,_,i,_,_ in obj.syms if n==sym]
    require(obj.sh[sec][5]==76 and len(obj.rela[sec])==19,"table length")
    offsets = []
    for index,(q,k,a,s) in enumerate(obj.rela[sec]):
        require(q==4*index and k==2 and obj.syms[s][0]==".text."+name,"branch reference")
        v = struct.unpack("<i",t.read(dest+q,4))[0]+dest-va
        require(v==a-q and 0<=v<t.fde[va]-va, "switch destination")
        offsets.append(v)
    return dict(relative_entries=offsets)


STRUCTS = {0x64928c8:"d s i m",0x64917e8:"t w",0x6491778:"pmdl pmln pmbm ubgln ubglm ubuln ubulm",
           0x6491718:"t p P c",0x6491688:"t l y b s ub us Mp mp",0x6491808:"t s",0x6491758:"u a"}


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    funcs = list(objects(path))
    objs = [reader.Object(p.read_bytes()) for p in (path/"release/deps").glob("bole_probe-*.bole_probe.*.rcgu.o")]
    visits = [x for x in funcs if any(typ+"$GT$..deserialize..__Visitor" in x[0] for typ in ("..SetBole","..GasAuctionChange"))
              and "10visit_enum17h" in x[0]]
    require(len(visits)==4,"visitor count")
    records = []
    bodies = b""
    for start,end,crate in [(0x46805a0,0x4681221,"rmp_serde"),(0x4681230,0x46818bd,"serde_json"),
                            (0x4684850,0x46849a3,"serde_json"),(0x46849b0,0x4684b8b,"rmp_serde")]:
        typ = "GasAuctionChange" if start>=0x4684850 else "SetBole"
        require(ledger[start][1:4]==[hex(end),str(end-start),""] and not ledger[start][-1]
                and t.fde[start]==end,"bounds")
        (visit,) = [x for x in visits if typ in x[0] and any(crate in op[3] for op in x[2])]
        record = measure(t, image, funcs, objs, start, end, crate, visit)
        record["type"] = typ
        record["source_offset"] = len(bodies)
        bodies += visit[1]
        records.append(record)
    forward, record = forwarder(t,image,ledger,funcs,objs,visits)
    record["source_offset"] = len(bodies)
    records.append(record)
    bodies += forward
    return bodies,dict(work_item="RE-001",target_sha256=reader.SHA,records=records)


def forwarder(t,image,ledger,funcs,objs,visits):
    start,end = 0x469ab30,0x469ab41
    require(t.fde[start]==end and ledger[start][1:4]==[hex(end),"17",""]
            and not ledger[start][-1],"forwarder extent")
    # Require the very same callee as the measured JSON pmu call in this build.
    (json_ops,) = [r for sym,_,r,_ in visits if "..SetBole" in sym
                   and any("serde_json" in s for _,_,_,s in r)]
    (callee,) = [s for q,k,a,s in json_ops if (q,k,a)==(1095,4,-4)]
    require("26deserialize_newtype_struct" in callee,"pmu helper")
    (name,code,ops,data), = [x for x in funcs if "Unvalidated" in x[0]
                            and "11deserialize17h" in x[0] and any(r[3]==callee for r in x[2])]
    require([(q,k,a) for q,k,a,_ in ops]==[(3,2,-4),(13,4,-4)],"forwarder fields")
    masks = fields(ops)
    target = t.read(start,end-start)
    stats = compare(code,target,masks)
    require(len(code)==end-start and stats["relocation_qualified"],"forwarder bytes")
    bindings = []
    for (q,k,a,sym),dest in zip(ops,[NAME,0x3a9ffd0],strict=True):
        require(rel(target,q,start)==dest,"forwarder destination")
        rec = dict(dest=hex(dest),value=target[q:q+4].hex())
        if dest==NAME:
            rec.update(data_ref(t,objs,sym,dest))
        else:
            require(sym==callee,"shared pmu callee")
            rec.update(symbol=sym,target_size=t.fde[dest]-dest)
        bindings.append(rec)
    for q in range(len(code)):
        bad = bytearray(target)
        bad[q] ^= 1
        masked = 3<=q<7 or 13<=q<17
        require(compare(code,bad,masks)["relocation_qualified"]==masked,"flip")
        if masked:
            require((rel(bad,3,start),rel(bad,13,start))!=(NAME,0x3a9ffd0),"redirect")
    calls = []
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for caller,expected in [(0x3b179b0,[0x3b1813b]),
                            (0x3b2db30,[0x3b30359,0x3b304fb,0x3b33a5e,0x3b384b7])]:
        body = t.read(caller,t.fde[caller]-caller)
        sites = [va for va,n,m,o in md.disasm_lite(body,caller) if (n,m,o)==(5,"call",hex(start))]
        require(sites==expected,"forwarder callers")
        calls.extend([hex(caller),hex(va),hex(start),t.read(va,5).hex()] for va in sites)
    return code,dict(start=start,end=end,error_crate="serde_json",type="Unvalidated",symbol=name,
                     source_body_sha256=sha(code),target_body_sha256=sha(target),target_hex=target.hex(),
                     comparison=stats,relocations=masks,bindings=bindings,frame=frame(data,name,image.frame(start)),
                     route=dict(calls=calls,shared_call_site=hex(0x4681676)))


def measure(t,image,funcs,objs,start,end,crate,visit):
    name,code,ops,data = visit
    rmp = crate=="rmp_serde"
    target = t.read(start,end-start)
    masks = fields(ops)
    stats = compare(code,target,masks)
    require(stats["relocation_qualified"] and len(code)==end-start,"body")
    bindings = []
    if start in (0x4684850,0x46849b0):
        table = None
        seed,decode = (0x394baf0,0x39aef60) if rmp else (0x3946ac0,0x3a200c0)
        dests = [seed,DROP,PARAMS,0x64928c8,decode,NEWTYPE,STR]
        dests += ([0x64dfed0,0x452a050,FORMAT,0x3046740,EMPTY,0x3b67750] if rmp
                  else [0x64e0900,EMPTY,0x3b676e0])
        roles = {seed:"12variant_seed",decode:"18deserialize_struct",DROP:"drop_in_place",
                 0x3046740:"6custom",0x3b67750:"12invalid_type",0x452a050:"Display",0x64dfed0:"Unexpected",
                 0x64e0900:"12invalid_type",0x3b676e0:"12invalid_type"}
    elif rmp:
        table = 0x7d401c
        dests = [0x394c9e0,table,DROP,0x64917e8,0x3b025c0,0x6491778,0x3ace6f0,
                 NAME,0x3aa6ca0,DROP,NAME,0x3aa6ca0,DROP,0x3989640,NAME,0x3aa6ca0,
                 0x6491718,0x3aff1a0,NAME,0x3a9d880,0x6491688,0x3ae57b0,0x6491808,
                 0x3ab30f0,DROP,NAME,0x3a9f8f0,DROP,DROP,0x6491758,0x3abe560]
        dests += [NEWTYPE,STR,0x64dfed0,0x452a050,FORMAT,0x3046740]*12+[UNIT,0x3b67750]*6
        roles = {0x394c9e0:"12variant_seed",DROP:"drop_in_place",0x3989640:"18deserialize_option",
                 0x3046740:"6custom",0x3b67750:"12invalid_type",0x452a050:"Display",0x64dfed0:"Unexpected"}
        for d in (0x3aa6ca0,0x3a9d880,0x3a9f8f0):
            roles[d]="26deserialize_newtype_struct"
    else:
        table = 0x7d4068
        dests = [0x39467f0,table,DROP,0x64917e8,0x3acfc10,0x6491778,0x3ab6c10,
                 NAME,0x3a9c250,DROP,NAME,0x3a9c250,DROP,0x398b900,NAME,0x3a9c250,
                 0x6491718,0x3adac40,NAME,0x3a9c8b0,0x6491688,0x3b1ace0,0x6491808,
                 0x3b185a0,DROP,NAME,0x3a9ffd0,DROP,DROP,0x6491758,0x3aeb6a0]
        dests += [NEWTYPE,STR,0x64e0900,UNIT,0x3b676e0]+[NEWTYPE,STR,0x64e0900]*4
        roles = {0x39467f0:"12variant_seed",DROP:"drop_in_place",0x398b900:"18deserialize_option",
                 0x64e0900:"12invalid_type",0x3b676e0:"12invalid_type"}
        for d in (0x3a9c250,0x3a9c8b0,0x3a9ffd0):
            roles[d]="26deserialize_newtype_struct"
    for (q,k,a,sym),dest in zip(ops,dests,strict=True):
        require(a==-4 and rel(target,q,start)==dest,"binding")
        bad = bytearray(target)
        bad[q] ^= 1
        require(compare(code,bad,masks)["relocation_qualified"] and rel(bad,q,start)!=dest,"operand")
        rec = dict(dest=hex(dest),value=target[q:q+4].hex())
        if dest==table:
            require(k==2 and sym==".rodata."+name,"switch")
            rec.update(jumps(t,reader.Object(data),sym,name,dest,start))
        elif dest in STRUCTS:
            require(k==2,"field table")
            rec.update(keys=field_names(t,objs,sym,dest))
        elif dest in (NAME,PARAMS,FORMAT,NEWTYPE,STR,UNIT,EMPTY):
            require(k==2,"constant field")
            rec.update(data_ref(t,objs,sym,dest))
        else:
            require(roles.get(dest,"14struct_variant") in sym,"callee")
            rec.update(symbol=sym.split("17h")[0])
            if dest in (0x64dfed0,0x64e0900):
                got = 0x5c4f380 if rmp else 0x5c54bd0
                require(k==9 and t.rela[dest]==(8,0,got) and got in t.fde,"GOT")
                rec.update(slot_target=hex(got))
            else:
                require(k==(2 if dest==0x452a050 else 4) and dest in t.fde,"code")
                rec["target_size"]=t.fde[dest]-dest
                bodies=[b for n,b,_,_ in funcs if n==sym]
                if bodies:
                    rec["object_size"]=len(bodies[0])
        bindings.append(rec)
    for q in (0,10,44,90,len(code)-1):
        bad = bytearray(target)
        bad[q] ^= 1
        require(not compare(code,bad,masks)["relocation_qualified"],"opcode control")
    record=dict(start=start,end=end,error_crate=crate,symbol=name.split("17h")[0],
                source_body_sha256=sha(code),target_body_sha256=sha(target),target_hex=target.hex(),
                comparison=stats,relocations=masks,bindings=bindings,frame=frame(data,name,image.frame(start)),
                route=paths(t,start))
    return record


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if r["source_offset"] < 0: raise ValueError("negative source offset")
        tag = {"SetBole":"DD","GasAuctionChange":"F"}.get(r["type"])
        label = (f"VoteGlobalAction {tag} buffered {r['type']} visit_enum ({r['error_crate']} error)"
                 if tag else "Unvalidated word JSON content forwarder sharing the SetBole pmu reader")
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="action-wire",
            start=va,end=end,label=label,
            source_kind="Rust 1.95.0 serde 1.0.229 derive, ThinLTO import limit 38",
            boundary_basis="Complete .text FDE with decoded callers and equal unwind",
            target_body_sha256=r["target_body_sha256"],evidence=ev,
            source=dict(path=src,encoding="binary",offset=r["source_offset"],length=end-va,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build_root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.build_root
    if args.build:
        for label, units in (("a",2), ("b",2)):
            build(root/label, units)
    code, doc = check(root/"a")
    require((code, doc) == check(root/"b"), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    for r in doc["records"]: print(hex(r["start"]), r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])

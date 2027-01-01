"""#3929, static node 115 VoteGlobalAction buffered mode visitors."""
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
WINDOW_PREFIX = "node115-vote-mode-visitors-"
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
                    "-Cllvm-args=-import-instr-limit=35"],
                   env=env, check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("mode_probe-*.mode_probe.*.rcgu.o")):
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


# start, outer tag, VoteGlobalAction call, wrapper, enum decoder, visitor call,
# variant seed, table of five relative jump targets
CASES = [
    (0x4683480,104,0x468b1c6,0x3b29020,0x397a170,0x397a32c,0x39442e0,0x7d4574),
    (0x4683770,104,0x4686a1d,0x3b2a1e0,0x397d860,0x397da1b,0x39521e0,0x7d4588),
    (0x468d7c0,106,0x46897dc,0x3b281e0,0x39711c0,0x397137c,0x394c670,0x7d4e4c),
    (0x468dcf0,106,0x4684f54,0x3b28b10,0x397d520,0x397d6db,0x3941a00,0x7d4e70),
]
FORMAT = 0x44f07a
NAME = 0x7db279
NEWTYPE = 0x6472af8
STR, UNIT = 0x646fb08,0x646fb38
DROP = 0x3b62630
SYMS = {DROP:"drop_in_place",0x3a9f8f0:"7wrapped",0x3a9ffd0:"7wrapped",
        0x64dfed0:"Unexpected",0x452a050:"Display",0x3046740:"6custom",
        0x3b67750:"12invalid_type",0x3b676e0:"12invalid_type",0x64e0900:"serde_json"}


def rel(body, q, va):
    return va + q + 4 + struct.unpack_from("<i", body, q)[0]


def paths(t, start, idx, upper, wrapper, decoder, site, seed, is_rmp):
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

    tag = "kkk" if idx == 104 else "mmm"
    word(0x6491fa8+16*idx,tag.encode())
    for i,c in enumerate(b"entm"):
        word(0x6491df8+16*i,bytes([c]))
    if is_rmp:
        outer,table,ins,select,read = 0x4689590,0x7d4b24,0x46895ec,0x3941840,0x468fbd0
        at,lookup = 0x394188e,0x468ffe6
        ref(seed+0x92,0x6491df8)
    else:
        outer,table,ins,select,read = 0x4684ce0,0x7d45cc,0x4684d31,0x3944f40,0x468f3a0
        at,lookup = 0x3944f8e,0x468f7bb
        ref(seed+0x89,0x6491df8)
    ref(ins,table)
    ref(lookup,0x6491fa8)
    branch = table+struct.unpack("<i",t.read(table+4*idx,4))[0]
    block = t.read(branch,upper+5-branch)
    require(upper-branch in (34,36) and all(op.startswith("mov") or op=="lea" for _,_,op,_ in
            md.disasm_lite(block[:-5],branch)), "dispatch")
    edges = [call(outer,outer+19,select),call(select,at,read),call(outer,upper,wrapper),
             call(wrapper,wrapper+16,decoder),call(decoder,site,start)]
    return dict(tag=tag,index=idx,entry=hex(branch),block=block.hex(),calls=edges)


def data_ref(t, objs, symbol, dest):
    (obj,sec,pos,size), = [(o,i,v,z) for o in objs for n,_,i,v,z in o.syms if n==symbol and i]
    off = obj.sh[sec][4]+pos
    raw = obj.b[off:off+size]
    require(raw == t.read(dest,size) and size == {FORMAT:30,NAME:11,NEWTYPE:16,STR:32,UNIT:32}[dest],
            "constant bytes")
    if dest in (STR,UNIT,NEWTYPE):
        (q,k,a,s), = obj.rela[sec]
        require((q,k,a) == (0 if dest==NEWTYPE else 24,1,0), "nested field")
        target = {NEWTYPE:0x7ae6b5,STR:0x5c4f180,UNIT:0x38dbd40}[dest]
        require(t.rela[dest+q]==(8,0,target),"relative pointer")
        sym = obj.syms[s][0]
        if dest == NEWTYPE:
            (_,b), = [(o,o.b[o.sh[i][4]+v:o.sh[i][4]+v+z]) for o in objs
                      for n,_,i,v,z in o.syms if n==sym and i]
            require(b==t.read(target,15)==b"newtype variant", "expected")
        else:
            require("Expected" in sym and target in t.fde,"formatter")
        return dict(data=raw.hex(),pointer=hex(target))
    if dest==NAME:
        require(raw==b"Unvalidated","newtype name")
    return dict(data=raw.hex())


def jumps(t,obj,sym,name,dest,va):
    sec, = [i for n,_,i,_,_ in obj.syms if n==sym]
    require(obj.sh[sec][5]==20 and len(obj.rela[sec])==5,"table length")
    offsets = []
    for index,(q,k,a,s) in enumerate(obj.rela[sec]):
        require(q==4*index and k==2 and obj.syms[s][0]==".text."+name,"branch reference")
        v = struct.unpack("<i",t.read(dest+q,4))[0]+dest-va
        require(v==a-q and 0<=v<t.fde[va]-va, "switch destination")
        offsets.append(v)
    return dict(relative_entries=offsets)


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    funcs = list(objects(path))
    objs = [reader.Object(p.read_bytes()) for p in (path/"release/deps").glob("mode_probe-*.mode_probe.*.rcgu.o")]
    visits = [x for x in funcs if "mode_probe..Mode$GT$..deserialize..__Visitor" in x[0]
              and "10visit_enum17h" in x[0]]
    require(len(visits)==2,"two specializations")
    records = []
    bodies = bytearray()
    for start,idx,upper,wrapper,decoder,site,seed,table in CASES:
        end = t.fde[start]
        row = ledger[start]
        require(row[1:4]==[hex(end),str(end-start),""] and not row[-1],"ledger")
        is_rmp = start in (0x4683480,0x468d7c0)
        route = paths(t,start,idx,upper,wrapper,decoder,site,seed,is_rmp)
        (name,code,ops,data), = [x for x in visits if any("rmp_serde" in op[3] for op in x[2])==is_rmp]
        target = t.read(start,end-start)
        masks = fields(ops)
        stats = compare(code,target,masks)
        require(stats["relocation_qualified"] and len(code)==end-start,"body")
        dests = [seed,table,DROP,DROP,NAME,0x3a9f8f0 if is_rmp else 0x3a9ffd0,DROP]
        if is_rmp:
            dests += [NEWTYPE,STR,0x64dfed0,0x452a050,FORMAT,0x3046740]+[UNIT,0x3b67750]*3
        else:
            dests += [UNIT,0x3b676e0,NEWTYPE,STR,0x64e0900]
        bindings = []
        for (q,k,a,sym),dest in zip(ops,dests,strict=True):
            require(a==-4 and rel(target,q,start)==dest,"binding")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and rel(bad,q,start)!=dest,"operand")
            rec = dict(dest=hex(dest),value=target[q:q+4].hex())
            if dest==table:
                require(k==2 and sym==".rodata."+name,"switch")
                rec.update(jumps(t,reader.Object(data),sym,name,dest,start))
            elif dest in (NAME,FORMAT,NEWTYPE,STR,UNIT):
                require(k==2,"constant field")
                rec.update(data_ref(t,objs,sym,dest))
            else:
                require(("12variant_seed" if dest==seed else SYMS[dest]) in sym,"callee")
                rec.update(symbol=sym.split("17h")[0])
                if dest in (0x64dfed0,0x64e0900):
                    addr = 0x5c4f380 if is_rmp else 0x5c54bd0
                    require(k==9 and t.rela[dest]==(8,0,addr) and addr in t.fde,"GOT")
                    rec.update(slot_target=hex(addr))
                else:
                    require(k==(2 if dest==0x452a050 else 4) and dest in t.fde,"code")
                if "7wrapped" in sym:
                    (_,tramp,rr,_), = [x for x in funcs if x[0]==sym]
                    require(tramp==b"\xe9\0\0\0\0" and len(rr)==1 and rr[0][:3]==(1,4,-4)
                            and "26deserialize_newtype_struct" in rr[0][3],"probe tail wrapper")
                    (_,helper,hr,_), = [x for x in funcs if x[0]==rr[0][3]]
                    rec.update(wrapper=tramp.hex(),callee=rr[0][3].split("17h")[0],
                               source=helper.hex(),fields=fields(hr),target_length=t.fde[dest]-dest)
            bindings.append(rec)
        for q in (0,1,ops[0][0]-1,ops[1][0]+4,len(target)-1):
            bad = bytearray(target)
            bad[q] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"],"opcode control")
        records.append(dict(start=start,end=end,source_offset=len(bodies),symbol=name.split("17h")[0],
                       source_body_sha256=sha(code),target_body_sha256=sha(target),target_hex=target.hex(),
                       comparison=stats,relocations=masks,bindings=bindings,frame=frame(data,name,image.frame(start)),
                       route=route,error="rmp-serde" if is_rmp else "serde_json"))
        bodies.extend(code)
    require(len(set(x["source_body_sha256"] for x in records))==2,"source shapes")
    return bytes(bodies),dict(work_item="RE-001",target_sha256=reader.SHA,records=records)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if not r["source_body_sha256"]: raise ValueError("empty source body sha")
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="action-wire",
            start=va,end=end,label=f"VoteGlobalAction {r['route']['tag']} buffered mode visit_enum ({r['error']})",
            source_kind="Rust 1.95.0 serde 1.0.229 derive, ThinLTO import limit 35",
            boundary_basis="Complete .text FDE with VoteGlobalAction switch path and equal unwind",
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
        for label, units in (("a",16), ("b",16)):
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

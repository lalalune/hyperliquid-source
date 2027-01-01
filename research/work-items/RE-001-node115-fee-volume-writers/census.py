"""#3929, static node 115 sparse fee volumes in MessagePack."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import shutil
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-fee-volume-writers-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, test=False):
    import os
    import tempfile
    require(not path.exists(), "use a fresh target directory")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE/"Cargo.toml.in", tmp/"Cargo.toml")
        shutil.copyfile(HERE/"Cargo.lock", tmp/"Cargo.lock")
        shutil.copytree(HERE/"src", tmp/"src")
        env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
        cmd = ["cargo","+1.95.0"]
        opts = ["--offline","--locked","-j2","--manifest-path",str(tmp/"Cargo.toml")]
        if test:
            subprocess.run(cmd+["test"]+opts,env=env,check=True)
        subprocess.run(cmd+["rustc"]+opts+["--release","--","-Copt-level=3","-Ccodegen-units=4","-Cllvm-args=-import-instr-limit=100"],env=env,check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("volume_probe-*.volume_probe.*.rcgu.o")):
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



AC, SR = 0x4d764f0, 0x4d77290
MAP, ARRAY, UINT, RESERVE = 0x57cdfd0, 0x57cee80, 0x57cfd20, 0x5963a10
ROLES = {MAP:"write_map_len", ARRAY:"write_array_len", UINT:"write_uint", RESERVE:"do_reserve_and_handle"}
DESTS = [MAP, ARRAY, UINT, UINT] + [RESERVE]*4


def incoming(t):
    # Decode each site from the unwind boundary, including calls through tuple serializers.
    parents = [
        (0x5aefeb0,1027,{0x5aeff77:0x57cf860,0x5aeff8f:0x528bf30,0x5aeffb0:0x57cf860,0x5af00f1:0x52c1530}),
        (0x528bf30,2300,{0x528c357:0x4d786d0}),
        (0x4d786d0,1336,{0x4d78a2c:0x52bf730,0x4d78a86:SR}),
        (0x4d70b50,1869,{0x4d70ee5:0x52bf730,0x4d70fc2:SR}),
        (0x52bf730,831,{0x52bf8ab:0x5316c30,0x52bf945:0x5316c30}),
        (0x5316c30,591,{0x5316d68:AC}),
        (0x52c1530,1631,{0x52c178e:0x53144a0}),
        (0x53144a0,591,{0x53145d8:SR})]
    keys = {0x4d70dd6:"D",0x4d70fac:"S",0x4d78959:"D",0x4d78a70:"S"}
    literals = {0x5aeff68:"user_states",0x5aeffa1:"daily_exchange_scaled_and_raw_vlms"}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    result = []
    for start,n,calls in parents:
        require(t.fde[start]==start+n, "parent FDE")
        code = t.read(start,n)
        ins = {a:(l,m,o) for a,l,m,o in md.disasm_lite(code,start)}
        require(sum(i[0] for i in ins.values())==n, "decode")
        observations = []
        for site,dest in calls.items():
            require(ins[site]==(5,"call",hex(dest)), "call")
            observations.append(dict(site=hex(site),callee=hex(dest),raw=t.read(site,5).hex()))
        for a in keys.keys() & ins.keys():
            require(ins[a][1:]==("mov","byte ptr [rcx + rsi], "+hex(ord(keys[a]))),"key")
            observations.append(dict(site=hex(a),key=keys[a],raw=t.read(a,ins[a][0]).hex()))
        for a in literals.keys() & ins.keys():
            key = literals[a]
            va = a+7+struct.unpack("<i",t.read(a+3,4))[0]
            require(ins[a][1]=="lea" and ins[a][2].startswith("rsi, [rip") and
                    ins[a+7][2]=="edx, "+hex(len(key)) and t.read(va,len(key))==key.encode(),"literal")
            observations.append(dict(site=hex(a),va=hex(va),key=key,raw=t.read(a,12).hex()))
        result.append(dict(start=hex(start),end=hex(start+n),sha256=sha(code),
                           observations=sorted(observations,key=lambda x:x["site"])))
    require(sum(len(p["observations"]) for p in result)==sum(len(p[2]) for p in parents)+6,"key count")
    return result

def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    callers = incoming(t)
    funcs = list(objects(path))
    dem = reader.demangle({f[0] for f in funcs} | {v for f in funcs for *_,v in f[2]})
    bodies, records, helpers = b"", [], {}
    bindings = {}

    def inspect(start, fn):
        name, code, ops, data = fn
        end = t.fde[start]
        require(end-start==len(code),"extent")
        target = t.read(start,len(code))
        masks = fields(ops)
        stats = compare(code,target,masks)
        require(stats["relocation_qualified"],"body")
        obj = reader.Object(data)
        links = []
        for (q,k,a,sym),dest in zip(ops,DESTS,strict=True):
            def resolve(b):
                return start+q+4+struct.unpack_from("<i",b,q)[0]
            require(resolve(target)==dest,"destination")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
            item = dict(dest=hex(dest),operand=target[q:q+4].hex())
            require(code[q:q+4]==bytes(4) and a==-4,"object field")
            require(k==4 and ROLES[dest] in dem[sym] and target[q-1]==232 and dest in t.fde,"PLT32")
            item.update(symbol=dem[sym])
            require(bindings.setdefault(sym,dest)==dest,"inconsistent symbol")
            if hex(dest) not in helpers:
                child, = [f for f in funcs if f[0]==sym]
                buf = child[1]
                raw = t.read(dest,t.fde[dest]-dest)
                detail = dict(source_hex=buf.hex(),target_sha256=sha(raw),
                              target_length=len(raw),source_length=len(buf),
                              relocations=fields(child[2]))
                if len(buf)==len(raw):
                    detail["comparison"] = compare(buf,raw,detail["relocations"])
                helpers[hex(dest)] = detail
            links.append(item)
        masked = {q+i for q,_,_,_ in ops for i in range(4)}
        for q in range(len(code)):
            if q in masked:
                continue
            bad = bytearray(target)
            bad[q] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"],"stable byte control")
        return dict(start=start,end=end,symbol=dem[name],source_body_sha256=sha(code),
                    target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                    comparison=stats,bindings=links,frame=frame(data,name,image.frame(start)))


    for va,name,label in [(AC,"PairAC","AddCrossScaledVlm"),(SR,"PairSR","ScaledAndRawVlm")]:
        end = t.fde[va]
        row = ledger[va]
        require(row[1:4]==[hex(end),"477",""] and not row[-1],"ledger")
        fn, = [f for f in funcs if "volume_probe::"+name+">::serialize" in dem[f[0]]]
        record = inspect(va,fn)
        record.update(source_offset=len(bodies),probe=label)
        bodies += fn[1]
        records.append(record)
        alt = SR if va==AC else AC
        require(not compare(fn[1],t.read(alt,477),fields(fn[2]))["relocation_qualified"], "swap")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,
                        parents=callers,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if not r['probe']:
            raise ValueError('empty probe label')
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="fees",
            start=va,end=end,label=f"MessagePack volume writer {r['probe']} ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and rmp-serde 1.3.0",
            boundary_basis="Complete .text FDE with volume field and tuple calls, inline keys and reviewed unwind",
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
        for label in ("a","b"):
            build(root/label, label=="a")
    code, doc = check(root/"a")
    require((code, doc) == check(root/"b"), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    for r in doc["records"]: print(hex(r["start"]), r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])

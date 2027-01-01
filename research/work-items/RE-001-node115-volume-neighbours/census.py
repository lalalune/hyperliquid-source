"""#3929, static node 115 residual trading state serializers."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import os
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-volume-neighbours-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]



HARNESS = ITEMS / "RE-002-node115-trading-state-encoders/harness"
TRIPLE = "x86_64-unknown-linux-gnu"
BALANCE = 0x4d79060
# Start, probe role, direct xrefs, and ordered operand destinations.
COUNTERS = (0x452a7a0,0x4e44e10)
OWNERS = {0x452a7a0:"exchange",0x4e44e10:"exchange",BALANCE:"assets",0x44988a0:"orderbook",0x4d79af0:"exchange"}
TARGETS = {
    0x4127ac0: ("SerializeStructVariant", (0x46b5f34,0x46b5f88,0x46b5fdf,0x46c0eb8,0x46c0ee5),
                [0x41c6610,0x3d51450,0x43bd910]),
    0x44988a0: ("Relationships",(0x449b3cd,0x449b82d),
                [0x7d0c8d,0x4641d80,0x7d1035,0x464dea0,0x7d082f,0x464dea0,0x64df508,0x43bd910,
                 0x64e0b08]+[0x43bd910]*4+[0x648cff8,0x64df520,0x648cfe0,0x64df848]),
    0x44f8ce0: ("SerializeStruct", (0x4481fbf,0x4482072,0x448209a), [0x41c6110,0x416bf00]),
    0x44f8df0: ("SerializeStruct", (0x4481839,), [0x4177e10]*2+[0x43bd910]*2),
    0x44fabe0: ("SerializeStruct", (0x449a3c1,), [0x7d0bd8,0x41c6110,0x4497300,0x43bd550,0x43bd910]),
    0x44fcc00: ("SerializeStruct", (0x449aa94,), [0x3d4f9a0,0x3d50540,0x415d540]+[0x3d51450]*2+[0x43bd910]*8),
    0x44fcf60: ("SerializeStruct", (0x4481801,), [0x7d1a3c,0x3d51450,0x43bd910,0x43bd910]),
    0x452a7a0: ("is_default",(0x3c30abd,0x3c30c1e,0x3c30d93,0x3d36c28,0x3d36e79),[0x456700]),
    BALANCE: ("UserBalance", (0x5315d08,), [0x57cdfd0,0x57cee80]+[0x57cfd20]*3+[0x5963a10]*6),
    0x4d79af0: ("SettledOutcomeSpec",(0x5038f6c,),
                [0x9160e1,0x510d230,0x4d7ac70,0x916b50,0x509f0d0,0x9166b6,0x509b8a0,0x9173a7,
                 0x5b2c010,0x64df508,0x5963a10,0x64e0b08,0x5963a10,0x91c251,0x64a1eb8,0x64df730,
                 0x5963a10,0x5963a10,0x649cec8,0x64df520,0x649ceb0,0x64df848]),
    0x4e0f570: ("SerializeStruct", (0x4d9615c,), [0x5184f50]+[0x5963a10]*2),
    0x4e44e10: ("is_default",(0x55fe50d,0x55fe66e,0x55fe7e3,0x56791d8,0x5679429),[0x456700]),
    0x5029b40: ("collect_seq", (0x508ce0b,), [0x513cba0]*2+[0x5963a10]*3+[
        0x91c45e,0x5b2c010,0x91c30f,0x5b2c010,0x64a1e58,0x64df520,0x64df508,
        0x5963a10,0x91b3cd,0x5b2c010,0x51029e0]),
    0x5083390: ("serialize_entry", (0x5194f7c,0x51952fc),
                [0x510d230,0x5192a10,0x91c251,0x64a1eb8,0x64df730,0x5963a10,0x5963a10]),
}
TEXT = {0x456700:struct.pack("<4I",0xf6401a,0,0,0xf6401a),0x7d0c8d:b"c",0x7d1035:b"p",0x7d082f:b"s",0x9160e1:b"o",
        0x916b50:b"f",0x9166b6:b"d",0x9173a7:b"\n",
        0x7d0bd8:b"t",0x7d1a3c:b"bridge2_withdraw_fee",0x91c45e:b"\n",0x91c30f:b",\n",
        0x91b3cd:b"[",0x91c251:b"internal error: entered unreachable code"}
LOC = {0x648cff8:(2022,9),0x648cfe0:(2032,9),0x649cec8:(2022,9),0x649ceb0:(2032,9),
       0x64a1e58:(1979,9),0x64a1eb8:(664,42)}
SLOTS = {0x64e0b08:("Error6syntax",8,0,96815104),0x64df848:("panic_const_sub_overflow",8,0,23600704),
         0x64df520:("panic_const_add_overflow",8,0,23600544),
         0x64df730:("panicking5panic",8,0,23596640),0x64df508:("memcpy",6,7,0)}


def build(root):
    require(not root.exists(),"fresh build directory")
    subprocess.run(["cargo","+1.95.0","build","--release","--offline","--locked",
                    "--target",TRIPLE,"--manifest-path",str(HARNESS/"Cargo.toml"),"--features",""],
                   env=dict(os.environ,CARGO_TARGET_DIR=str(root.resolve()),RUSTFLAGS="-C save-temps",
                            CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",CARGO_BUILD_JOBS="4"),check=True)


def incoming(t):
    import bisect
    boundaries = sorted(t.fde)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    found = {}
    def caller(site,dest):
        a = boundaries[bisect.bisect_right(boundaries,site)-1]
        end = t.fde[a]
        block = t.read(a,end-a)
        ins = {v:(n,m,o) for v,n,m,o in md.disasm_lite(block,a)}
        require(sum(i[0] for i in ins.values())==end-a and ins[site]==(5,"call",hex(dest)),"caller")
        return dict(start=hex(a),end=hex(end),site=hex(site),dest=hex(dest),
                    context=t.read(max(a,site-24),site+5-max(a,site-24)).hex())
    for va,(_,sites,_) in TARGETS.items():
        found[va]=[caller(x,va) for x in sites]
    for site,dest in [(0x52eca5b,0x5315bd0),(0x52ecaf5,0x5315bd0),(0x4d788eb,0x52ec8f0),
                      (0x528c357,0x4d786d0),(0x5aeff8f,0x528bf30)]:
        found[BALANCE].append(caller(site,dest))
    require(t.read(0x93e7c1,11)==b"user_states" and
            0x5aeff6f+struct.unpack("<i",t.read(0x5aeff6b,4))[0]==0x93e7c1,"user states")
    for a,c in [(0x4d7881e,98),(BALANCE+0xb3,116),(BALANCE+0x111,104),(BALANCE+0x16b,101)]:
        require(t.read(a,4)==bytes([0xc6,4,0x31,c]),"key")
    # Check outer keys independently of the matching nested body.
    for load,addr,value in [(0x449b37a,0x7d1148,b"R"),(0x449b7da,0x7d1148,b"R"),
                            (0x4d7a7b1,0x459f58,b"sots")]:
        raw = t.read(load,15)
        require(raw[:3]==bytes.fromhex("488d35") and load+7+struct.unpack_from("<i",raw,3)[0]==addr
                and raw[7:11]==bytes.fromhex("4889e7ba") and struct.unpack_from("<I",raw,11)[0]==len(value)
                and t.read(addr,len(value))==value,"outer key")
    require(caller(0x4d7a803,0x5038c70)["start"]=="0x4d7a760","history")
    for va,site,key in [(0x452a7a0,0x3c30daa,0x7ba257),(0x452a7a0,0x3d36e89,0x7ba257),
                        (0x4e44e10,0x55fe7fa,0x929573),(0x4e44e10,0x5679439,0x929573)]:
        raw = t.read(site,7)
        require(raw[:3]==bytes.fromhex("488d35") and site+7+struct.unpack_from("<i",raw,3)[0]==key
                and t.read(key,2)==b"ac","counter key")
        found[va].append(dict(load=hex(site),raw=raw.hex(),address=hex(key),literal="ac"))
    return found


def check(path):
    t = reader.Target()
    frames = unwind.Image(t.b,unwind.TARGET_NAMES)
    callers = incoming(t)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(row[0],16):row for row in csv.reader(f,delimiter="\t") if row[0].startswith("0x")}
    lengths = {t.fde[a]-a:a for a in TARGETS if a!=COUNTERS[1]}
    require(len(lengths)==len(TARGETS)-1,"ambiguous size")
    candidates = {a:[] for a in TARGETS}
    symbols, definitions = {}, {}
    files = sorted((path/TRIPLE/"release/deps").glob("*.o"))
    for file in files:
        data = file.read_bytes()
        if data[:4]!=b"\x7fELF":
            continue
        obj = reader.Object(data)
        for name,_,sc,off,_ in obj.syms:
            if sc and sc<len(obj.sh) and "anon" in name:
                definitions.setdefault(name,[]).append((obj,obj.sh[sc][4]+off))
        for sym,code,ops in obj.functions():
            symbols.setdefault(sym,[]).append((code,ops))
            va = lengths.get(len(code))
            if va is None or TARGETS[va][0] not in sym or (va not in COUNTERS and "serialize" not in sym.lower()):
                continue
            if any(a!=-4 or k not in (2,4,9) for _,k,a,_ in ops):
                continue
            if compare(code,t.read(va,len(code)),fields(ops))["relocation_qualified"]:
                candidates[va].append((sym,code,ops,obj))
    candidates[COUNTERS[1]] = candidates[COUNTERS[0]]
    bodies,records,offsets = b"",[],{}
    for va,(role,sites,dests) in TARGETS.items():
        require(candidates[va],"no probe "+hex(va))
        sym,code,ops,obj = min(candidates[va],key=lambda x:x[0])
        target = t.read(va,len(code))
        row = ledger[va]
        require(row[1:4]==[hex(t.fde[va]),str(len(code)),""] and not row[-1],"residual")
        masks = fields(ops)
        links = []
        for (q,k,a,s), dest in zip(ops,dests,strict=True):
            def resolve(buf):
                return va+q+4+struct.unpack_from("<i",buf,q)[0]
            require(code[q:q+4]==bytes(4) and resolve(target)==dest,"operand")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"operand control")
            item = dict(dest=hex(dest),operand=target[q:q+4].hex())
            if dest in TEXT:
                require(k==2,"literal kind")
                val = TEXT[dest]
                choices = [(obj,obj.sh[sc][4]+off) for name,_,sc,off,_ in obj.syms if name==s and sc]
                options = choices or definitions[s]
                require({o.b[i:i+len(val)] for o,i in options}=={val} and t.read(dest,len(val))==val,"literal")
                item.update(literal_hex=val.hex())
            elif dest in LOC:
                locations = [obj.location(s)] if obj.location(s) else [o.location(s) for o,_ in definitions[s]]
                (filename,line,col), = {tuple(loc) for loc in locations if loc}
                pname,pl,pc = t.location(dest)
                require(k==2 and filename.endswith("serde_json-1.0.154/src/ser.rs") and
                        pname.endswith("z_vendor/serde_json/src/ser.rs") and
                        (line,col)==(pl,pc)==LOC[dest],"Location")
                item.update(line=line,column=col)
            elif dest in SLOTS:
                fragment,*entry = SLOTS[dest]
                require(k==9 and fragment in s and t.rela[dest]==tuple(entry),"GOT")
                if entry[0]==8:
                    require(entry[2] in t.fde,"GOT target")
                item.update(symbol=s,slot=entry)
            else:
                opcode = {(0x44fabe0,0x86):b"\xe9",(0x4e0f570,0x52):b"\xe9",
                          (0x44f8df0,6):b"\x0f\x85",(0x44f8df0,0x5e):b"\xe9"}.get((va,q),b"\xe8")
                require(k==4 and target[q-len(opcode):q]==opcode and dest in t.fde,"direct")
                item.update(opcode=opcode.hex())
                raw = t.read(dest,t.fde[dest]-dest)
                children = symbols.get(s,[])
                item.update(symbol=s,target_length=len(raw),target_sha256=sha(raw),
                            source_lengths=sorted({len(b) for b,_ in children}))
                equal = [(b,rs) for b,rs in children if len(b)==len(raw) and
                         all(kk in (2,4,9) for _,kk,_,_ in rs)]
                if len(equal)==1:
                    b,rs = equal[0]
                    item.update(source_hex=b.hex(),relocations=fields(rs),comparison=compare(b,raw,fields(rs)))
            links.append(item)
        masked = {q+i for q,_,_,_ in ops for i in range(4)}
        for i in range(len(code)):
            if i not in masked:
                bad = bytearray(target)
                bad[i] ^= 1
                require(not compare(code,bad,masks)["relocation_qualified"],"stable byte control")
        require(compare(code,target,masks)["relocation_qualified"],"matched body")
        if code not in offsets:
            offsets[code] = len(bodies)
            bodies += code
        records.append(dict(start=va,end=t.fde[va],source_offset=offsets[code],symbol=sym,
                    source_body_sha256=sha(code),target_body_sha256=sha(target),target_hex=target.hex(),
                    relocations=masks,comparison=compare(code,target,masks),bindings=links,refs=callers[va],
                    frame=frame(obj.b,sym,frames.frame(va))))
    require(len(offsets)==len(TARGETS)-1,"one twin pair")
    return bodies,dict(work_item="RE-001",target_sha256=reader.SHA,records=records)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if end <= va: raise ValueError("inverted range")
        first = va in OWNERS
        label = (TARGETS[va][0]+(" MessagePack writer" if va==BALANCE else " JSON writer") if first else
                 "serde "+TARGETS[va][0]+" specialization, value type unresolved")
        if va in COUNTERS:
            label = "AbstractionCounters default predicate"
        reuse = ", reused at both ac sites" if va in COUNTERS else ""
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component=OWNERS.get(va,"foundation"),dependency=None if first else "vendored-crates",
            start=va,end=end,label=label+" ("+hex(va)+")",
            source_kind="Rust 1.95.0 ThinLTO, RE-002-node115-trading-state-encoders (16 units)"+reuse,
            boundary_basis="Complete .text FDE with decoded caller sites, operands and reviewed unwind",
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
    if args.build:
        for sub in ("16","second"):
            build(args.build_root/sub)
    code, doc = check(args.build_root/"16")
    require((code,doc)==check(args.build_root/"second"),"repeat")
    for name,data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,name)
        print(sha(data),name)
    for r in doc["records"]:
        print(hex(r["start"]),r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])

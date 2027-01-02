"""Resolve the #115 EVM count-replacement miss, including both map cleanup edges."""
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT/"research/work-items"
PREV = ITEMS/"RE-001-node115-evm-pool-prune"
sys.path.insert(0,str(PREV))
import replay_prune as prune
from replay_prune import (base, closure, compare, resolve, sha, insertion, names, ELFFile, Image,
                          eh_frame_records, load, upsert_windows, FP, FREE, CLEAN, RESUME)
pool = insertion.prior["lookup"]["pool"]
REPLACE, INSERT, DROP = pool.POOL, pool.INSERT, pool.DROP
ID = "node115-evm-pool-replace-4210ce0"
OP = [INSERT,DROP,FREE,DROP,FREE,RESUME,CLEAN]
VECTORS = (0x3cef090,0x3f1dbf0)


def report(t,a,pair):
    obj,fn = pair
    info = compare(t,a,pair)
    return dict(**info,target_length=t.fde[a]-a,source=fn[1].hex(),
                relocations=base.rows_for(fn))


def helpers(t,functions,data,insert,drop):
    pair = functions[insert]
    refs = names(*pair)
    dest = [resolve(t,INSERT+x) for x,k,s,d in pair[1][2]]
    if not (dest == [0x3cd2170,0x3707410,0x4547d00,0x7c624d,0x647dc88,0x64df770,
                    0x7c624d,0x647dc88,0x64df770,VECTORS[0],CLEAN,VECTORS[1],RESUME,CLEAN]):
        raise AssertionError()
    result = {hex(INSERT):report(t,INSERT,pair)}
    for i in (0,1,2,9,11):
        a = dest[i]
        child = functions[refs[i]]
        row = report(t,a,child)
        if a in VECTORS:
            edges = [(x,resolve(t,a+x),name) for (x,k,s,d),name in zip(child[1][2],names(*child),strict=True)
                     if x in (49,145)]
            if not (edges == [(49,DROP,drop),(145,DROP,drop)]):
                raise AssertionError()
            row["payload_calls"] = edges
        result[hex(a)] = row
    if not (refs[9] != refs[11]):
        raise AssertionError()
    if not (result[hex(VECTORS[0])]["source"] == result[hex(VECTORS[1])]["source"]):
        raise AssertionError()
    if not (result[hex(0x4547d00)]["length"] == 291 and t.fde[0x4547d00]-0x4547d00 == 292):
        raise AssertionError()
    result[hex(DROP)] = report(t,DROP,functions[drop])
    if not (t.fde[DROP]-DROP == 748 and result[hex(DROP)]["length"] == 752):
        raise AssertionError()
    sibling = 0x4233530
    result[hex(sibling)] = report(t,sibling,functions[drop])
    for a,r in result.items():
        expected = "extent mismatch" if int(a,16) in (DROP,0x4547d00) else "qualified"
        if not (r["result"] == expected):
            raise AssertionError()
    if not (refs[3:6] == refs[6:9]):
        raise AssertionError()
    owner,msg = data[refs[3]]
    if not (owner.bytes(msg["st_shndx"]) == t.read(0x7c624d,20) == b"Out of bounds access"):
        raise AssertionError()
    owner,loc = data[refs[4]]
    src = owner.bytes(loc["st_shndx"])
    if not (src == struct.pack("<QQII",0,99,64,17)):
        raise AssertionError()
    k,s,d = owner.relocs[loc["st_shndx"]][0]
    if not (k == 1 and s["st_value"] == d == 0):
        raise AssertionError()
    path = owner.bytes(s["st_shndx"])[:99]
    if not (path.endswith(b"/l1_map/entry.rs")):
        raise AssertionError()
    if not (t.rel[0x647dc88] == 0x4402cd and t.read(0x4402cd,24) == b"base/src/l1_map/entry.rs"):
        raise AssertionError()
    if not (t.read(0x647dc88,24) == struct.pack("<QQII",0,24,64,17)):
        raise AssertionError()
    return dict(functions=result,targets=list(map(hex,dest)),source_location=src.hex(),source_path=path.decode())


def inventory(t,g):
    # The member set and every caller remain unchanged. Emit just the new row.
    old = (PREV/"members.tsv").read_bytes()
    summary = json.loads((PREV/"records.json").read_bytes())
    if not (summary["target_sha256"] == base.SHA):
        raise AssertionError()
    if not (summary["inventory"]["members_sha256"] == sha(old)):
        raise AssertionError()
    header,*rows = csv.reader(old.decode().splitlines(),delimiter="\t")
    if not (len(rows) == len({r[0] for r in rows}) == 3634):
        raise AssertionError()
    for r in rows:
        if not (g.end[int(r[0],16)] == int(r[1],16)):
            raise AssertionError()
    row, = [r for r in rows if r[0] == hex(REPLACE)]
    if not (row[1:4] == ["0x4210dfe","evm","miss"]):
        raise AssertionError()
    if not (row[5] == "-" and row[8] == str(len(g.referrers(REPLACE))) == "3"):
        raise AssertionError()
    row[3:5] = ["reloc",ID]
    splits = {c:Counter(r[3] for r in rows if r[2]==c) for c in closure.LANE}
    if not (splits["evm"] == dict(raw=170,reloc=361,open=51)):
        raise AssertionError()
    return dict(prior_sha256=sha(old),columns=header,updated=row,split=splits,total=Counter(r[3] for r in rows))


def run():
    prune.WORK = ROOT/"work/evm-pool-replace"
    hashes,functions,data = prune.objects("first")
    if not (hashes == prune.objects("second")[0]):
        raise AssertionError()
    t = base.Target()
    obj,fn = functions["replace"]
    insert,drop,_,again,*_ = names(obj,fn)
    if not ("6insert17" in insert and drop == again and prune.NAMES[DROP] in drop):
        raise AssertionError()
    if not (compare(t,REPLACE,(obj,fn))["result"] == "qualified"):
        raise AssertionError()
    if not (len(fn[1]) == 286 and fn[4] == 0):
        raise AssertionError()
    raw = t.read(REPLACE,286)
    if not ([a for a in t.bylen[286] if t.read(a,286)==raw] == [REPLACE]):
        raise AssertionError()
    graph = closure.Graph(t.raw,"--cache" in sys.argv)
    trace = pool.trace(t,graph)
    aux = helpers(t,functions,data,insert,drop)
    bindings = []
    for (x,k,s,d),name,b in zip(fn[2],names(obj,fn),OP,strict=True):
        if not (d == -4 and k == (9 if b in (FREE,CLEAN) else 4)):
            raise AssertionError()
        if not (fn[1][x:x+4] == bytes(4) and resolve(t,REPLACE+x) == b):
            raise AssertionError()
        if b != INSERT:
            if not (prune.NAMES[b] in name):
                raise AssertionError()
        bindings.append([x,name,hex(b)])
    accepted = insertion.prior["leaves"]["accepted"]
    if not (accepted(REPLACE,fn[1],raw,bindings)):
        raise AssertionError()
    if not (not accepted(REPLACE,fn[1],raw[:-1],bindings)):
        raise AssertionError()
    if not (not accepted(REPLACE,fn[1],t.read(REPLACE+1,286),bindings)):
        raise AssertionError()
    for i in range(286):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accepted(REPLACE,fn[1],bad,bindings)):
            raise AssertionError()
    frame, = [r for r in eh_frame_records(t.raw)[1] if r["start"] == REPLACE]
    with open(obj.sections[fn[3]].stream.name,"rb") as f:
        cfi = insertion.prior["leaves"]["unwind"](ELFFile(f),Image(t.raw),frame,fn[0])
    left,right = (bytes.fromhex(cfi[k]) for k in ("source_fde","target_fde"))
    short,long = sorted((left[21:],right[21:]),key=len)
    if not (left[12:17] == right[12:17] and long in (short,short+bytes(4))):
        raise AssertionError()
    controls = {key:report(t,REPLACE,prune.objects(key)[1]["replace"]) for key in ("direct","negative")}
    if not (controls["direct"]["length"] == 697):
        raise AssertionError()
    if not (controls["negative"]["length"] == 286 and controls["negative"]["different_unmasked"]):
        raise AssertionError()
    fields = base.rows_for(fn)
    metrics = base.byte_progress.compare(fn[1],raw,fields)
    record = dict(target_sha256=base.SHA,objects=hashes,source_sha256=sha(fn[1]),target_body_sha256=sha(raw),
                  trace=trace,bindings=bindings,relocations=fields,helpers=aux,unwind=cfi,controls=controls,
                  imports=insertion.prior["imports"](t),inventory=inventory(t,graph),comparison=metrics)
    print(metrics["raw_equal_bytes"],metrics["non_relocation_bytes"],record["inventory"]["total"])
    encoded = (json.dumps(record,indent=1,sort_keys=True)+"\n").encode()
    evidence,source = HERE/"records.json",HERE/"body.bin"
    if "--write" in sys.argv:
        evidence.write_bytes(encoded)
        source.write_bytes(fn[1])
    if not (evidence.read_bytes() == encoded and source.read_bytes() == fn[1]):
        raise AssertionError()
    if "--write" in sys.argv and "--register" not in sys.argv:
        return
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (evidence,source)}
    window = dict(id=ID,label="EVM pool counted replacement of a per-address transaction vector",
                  component="evm",target="node115",start=REPLACE,end=t.fde[REPLACE],target_body_sha256=sha(raw),
                  source_kind="Rust 1.95.0 ThinLTO, layout probe",
                  boundary_basis="Complete FDE, STT_FUNC, nine callers, CFI and operand checks",
                  evidence=str(evidence.relative_to(ROOT)),
                  source=dict(path=str(source.relative_to(ROOT)),encoding="binary",offset=0,length=286,
                              body_sha256=sha(fn[1])),
                  relocations=dict(path=str(evidence.relative_to(ROOT)),pointer=["relocations"]))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"]=="node115" and
            w["start"]<t.fde[REPLACE] and REPLACE<w["end"]]
    if not (hits == [window] or (not hits and "--register" in sys.argv)):
        raise AssertionError(hits)
    if "--register" in sys.argv:
        upsert_windows([window],shard=FP,evidence=pins)
        path = Path(FP)
        path.write_text(json.dumps(json.loads(path.read_text()),indent=2)+"\n")
    else:
        if not (window in json.loads(Path(FP).read_bytes())["windows"]):
            raise AssertionError()
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    run()

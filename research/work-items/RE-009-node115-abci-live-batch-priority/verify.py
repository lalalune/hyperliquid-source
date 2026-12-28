"""RE-009 #3923. Third checked-row partition and chained fold, node #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items").resolve()
sys.path.insert(0, str(BASE / "RE-009-node115-abci-action-envelope"))
from measure import ROOT, Target, compare, imports, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INPUTS = [BASE/"RE-009-node115-abci-history-heights/probe.rs",
          BASE/"RE-009-abci-batch-priority/priority.rs", HERE/"up.rs", HERE/"tests.rs"]
PART, FOLD, CHAIN, VEC = 0x22ee150, 0x2b7f060, 0x2314d70, 0x2305400
RESERVE, GROW, ITER, STATUS = 0x231e050, 0x231dc90, 0x28260e0, 0x2308120
COMMON = ["rustc","+1.95.0","-Awarnings","--edition=2024","-O","-Coverflow-checks=y"]
UP = COMMON + ["--crate-type=rlib","-Ccodegen-units=1","up.rs"]
SINK = "-Cllvm-args=-disable-postra-machine-sink"
RUN = COMMON + ["-Ccodegen-units=3","-Cllvm-args=-threads=2","-Clto=thin","--emit=obj",
                SINK,"run.rs","--extern","up=libup.rlib"]
HEADER = """
use up::*;
unsafe extern "Rust" {
    fn ext_bool(p: &Kind) -> bool;
    fn ext_alo(p: &Kind) -> bool;
}
"""
MAIN = 'fn main() { std::hint::black_box(by_priority as *const ()); }'
TOKENS = {PART:"11by_priority", FOLD:"106_$LT$core..iter..adapters..chain", CHAIN:"drop_in_place$LT$core..iter..adapters..chain",
          VEC:"drop_in_place$LT$alloc..vec..Vec$LT$up..Checked", RESERVE:"do_reserve_and_handle",
          GROW:"11finish_grow", ITER:"IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop",
          STATUS:"drop_in_place$LT$up..Status"}
SLOTS = {
    0x64df508:("memcpy",None), 0x64df568:("memmove",None),
    0x64e4f50:("8grow_one",0x5962fc0), 0x64e4f58:("ext_bool",0x36c5b00),
    0x64e4f60:("ext_alo",0x36c5680), 0x64df4c0:("panic_in_cleanup",0x1680cab),
    0x64df498:("handle_error",0x141e264), 0x64df480:("_rjem_malloc",0x6355830),
    0x64df580:("_rjem_rallocx",0x635a790), 0x64df588:("_rjem_realloc",0x635a7a0),
    0x64df590:("_rjem_mallocx",0x63577f0),
    0x64df4a0:("_rjem_sdallocx",0x635de30),
}


def build(lib, src, default=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder/"up.rs").write_text(lib, encoding="utf-8")
        (folder/"run.rs").write_text(src, encoding="utf-8")
        subprocess.run(UP,cwd=tmp,check=True)
        subprocess.run([x for x in RUN if not default or x != SINK],cwd=tmp,check=True)
        models = {}
        for file in sorted(folder.glob("run.run.*.rcgu.o")):
            o = uw.Object(file.read_bytes())
            for names,sec,pos,size in o.functions():
                for name in names:
                    for va,token in TOKENS.items():
                        if token not in name:
                            continue
                        require(va not in models,name)
                        body = o.body(sec,pos,size)[0]
                        rows,symbols = [],[]
                        for k,(kind,sym,add) in sorted(o.relocations(sec).items()):
                            require(pos <= k <= pos+size-4 and add == -4 and
                                    body[k-pos:k-pos+4] == bytes(4),name)
                            rows.append(dict(offset=k-pos,kind=kind,width=4,addend=add))
                            symbols.append(o.symbol(sym))
                        models[va] = body,dict(symbol=name,length=size,sha256=sha(body),
                            relocations=rows,symbols=symbols,unwind=o.frame(sec,pos))
        return models


def context(t):
    owner = 0x2706500
    body = t.body(owner)
    sites = [(i.address,dst) for i,dst in refs(t,owner,body).values() if dst in (PART,0x231b9c0)]
    require([v for _,v in sites] == [PART,0x231b9c0],sites)
    require(imports(t)[0x63f0a50] == "_Unwind_Resume","PLT")
    def read(name):
        s, = [s for s in t.sections if s["name"] == name]
        return t.read(s["address"],s["size"])
    names,table,rel = map(read,[".dynstr",".dynsym",".rela.dyn"])
    for slot,(name,target) in SLOTS.items():
        if target is None:
            info, = [info for at,info,add in struct.iter_unpack("<QQq",rel)
                     if at == slot and info & 0xffffffff == 6 and add == 0]
            pos, = struct.unpack_from("<I",table,24*(info>>32))
            require(names[pos:names.index(0,pos)] == name.encode(),name)
        else:
            require(t.relative[slot] == target and target in t.fdes,name)
    print("batch fold",hex(owner),[(hex(i),hex(v)) for i,v in sites])
    return dict(owner=hex(owner),sha256=sha(body),sites=sites,slots=SLOTS)


def measure(t, models):
    raw, sources, records = bytearray(), [], []
    image = uw.Image(t.data)
    for va in TOKENS:
        code,m = models[va]
        sources.append(dict(m,offset=len(raw)))
        raw.extend(code)
        native = t.body(va)
        rows = m["relocations"]
        result = compare(code,native,rows) if len(native) == len(code) else None
        frame = image.frame(va)
        gaps = uw.differences(m["unwind"],frame)
        record = dict(start=va,end=va+len(native),fde=t.fdes[va]["fde"],target_body_sha256=sha(native),
                      source_body_sha256=sha(code),comparison=result,unwind=frame,unwind_differences=gaps)
        records.append(record)
        print(hex(va),len(code),"vs",len(native),result and result["raw_equal_bytes"],
              result and result["non_relocation_bytes"],len(rows),gaps)
        if va in (RESERVE,ITER,STATUS):
            continue
        require(result and result["relocation_qualified"],hex(va))
        if va == GROW:
            require(not gaps,"growth frame")
        else:
            require(gaps == ["personality"] and m["unwind"]["personality"] == "rust_eh_personality"
                and frame["personality"] == "0x5cad7b0",gaps)
        require("range" in uw.differences(dict(m["unwind"],range=len(code)-1),frame),"extent")
        if va != GROW:
            require("lsda" in uw.differences(dict(m["unwind"],lsda=None),frame),"LSDA")
        edges = refs(t,va,native)
        require(sorted(edges) == [r["offset"] for r in rows],"operands")
        placed,links = bytearray(code),[]
        for r,sym in zip(rows,m["symbols"],strict=True):
            off = r["offset"]
            ins,dst = edges[off]
            if dst in SLOTS:
                require(r["kind"] == 9 and SLOTS[dst][0] in sym,sym)
            else:
                expected = "_Unwind_Resume" if dst == 0x63f0a50 else models[dst][1]["symbol"]
                require(r["kind"] == 4 and sym == expected,(sym,expected))
            links.append(dict(site=hex(ins.address),operand=hex(dst),symbol=sym))
            struct.pack_into("<i",placed,off,dst-va-off-4)
            bad = bytearray(native)
            bad[off] ^= 1
            require(compare(code,bad,rows)["relocation_qualified"] and
                    refs(t,va,bad)[off][1] != dst,"destination control")
        require(placed == native,"placement")
        require(not compare(bytes([code[0]^1])+code[1:],native,rows)["relocation_qualified"],"opcode")
        record["links"] = links
        if va in (PART,FOLD):
            peers = [v for v,f in t.fdes.items() if f["end"]-v == len(code)]
            hits = [v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
            print("same-size FDEs",len(peers),"hits",list(map(hex,hits)))
            require(hits == [va],hits)
            record.update(equal_size=peers,hits=hits)
    return raw,dict(target_sha256=SHA,models=sources,records=records,context=context(t))


def run(write):
    t = Target()
    require(sha(t.data) == SHA,SHA)
    alloc,part,lib,tests = (p.read_text(encoding="utf-8") for p in INPUTS)
    src = alloc.split("use std::collections")[0]+HEADER+part+MAIN
    print(SHA)
    print(*UP)
    print(*RUN)
    print("run.rs",sha(src.encode()))
    models = build(lib,src)
    require(models == build(lib,src),"repeat")
    raw,doc = measure(t,models)
    doc["controls"] = []
    for name,x in [("default",src),("tag",src.replace("0x86","0x87")),
                   ("order",src.replace(".chain(alo)\n        .chain(cancel)",".chain(cancel)\n        .chain(alo)"))]:
        trial = build(lib,x,name=="default")
        if name == "default":
            candidate,meta = trial[RESERVE]
            result = compare(candidate,t.body(RESERVE),meta["relocations"])
            require(result["relocation_qualified"],"default reserve")
            doc["default_reserve"] = dict(meta,offset=len(raw),comparison=result)
            raw.extend(candidate)
            print("default reserve qualifies",len(candidate))
        code,m = trial[PART]
        result = compare(code,t.body(PART),m["relocations"]) if len(code)==2308 else None
        require(not result or not result["relocation_qualified"],name)
        doc["controls"].append(dict(m,control=name,offset=len(raw),comparison=result))
        raw.extend(code)
        print("rejected",name,len(code),result and result["raw_equal_bytes"])
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"test.rs").write_text(lib+part+tests, encoding="utf-8")
        subprocess.run(COMMON+["--test","test.rs"],cwd=tmp,check=True)
        subprocess.run(["./test","--quiet"],cwd=tmp,check=True,stdout=subprocess.PIPE)
        print("priority and stable order passed")
    doc["inputs"] = {p.name:sha(p.read_bytes()) for p in INPUTS}
    output = (json.dumps(doc,indent=2,default=bytes.hex)+"\n").encode()
    for filename,data in [("bodies.bin",bytes(raw)),("census.json",output)]:
        path = HERE / filename
        if write:
            path.write_bytes(data)
        saved = path.read_bytes()
        require(data == saved or (filename == "census.json" and
                stable_symbols(saved) == stable_symbols(data)), filename)
        print(filename,sha(saved))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    run(parser.parse_args().write)

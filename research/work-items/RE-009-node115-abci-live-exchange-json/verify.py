"""Static exchange field writer comparison against Linux x86-64 node #115."""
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
from measure import ROOT, Target, compare, location, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROBE = BASE / "RE-009-i3923-abci-json-field-writers-115/probe"
INPUTS = [PROBE/"src/main.rs", PROBE/"Cargo.toml", PROBE/"Cargo.lock", HERE/"wrapped.rs"]
VA, CALLER = 0x22ebc70, 0x26a2c80
KEY, MSG = 0x458fc8, 0x5f2167
SITES = {0x6433bb0:"ser.rs:664:42", 0x642dc18:"ser.rs:2022:9"}
PANICS = {0x64df730:("9panicking5panic",0x1680e60),
          0x64df520:("panic_const_add_overflow",0x1681da0)}
CALLS = {0x26077c0:"13serialize_key", 0x2c6c800:"..Far", 0x232b070:"10end_object",
         0x231e050:"do_reserve_and_handle"}
EDGES = [KEY,0x26077c0,0x2c6c800,0x232b070,0x231e050,MSG,0x6433bb0,0x64df730,
         0x231e050,0x642dc18,0x64df520]
FLAGS = ["--edition=2021","-Awarnings","-O","-Clto=thin","-Coverflow-checks=y",
         "-Cllvm-args=-threads=2","--emit=obj","--crate-name=abci_json_fields","-Ccodegen-units=8"]


def build(src):
    dep = (ROOT/"work/json78/release/deps").resolve()
    args = ["rustc","+1.95.0",*FLAGS,"-L","dependency="+str(dep)]
    for name in ("serde","serde_json","tikv_jemallocator"):
        lib, = dep.glob("lib"+name+"-*.rlib")
        args.extend(["--extern",name+"="+str(lib)])
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder/"main.rs").write_text(src)
        subprocess.run([*args,"main.rs"],cwd=tmp,check=True)
        objects = [uw.Object(f.read_bytes()) for f in sorted(folder.glob("abci_json_fields.abci_json_fields.*.rcgu.o"))]
        funcs = {name:(o,sec,pos,n) for o in objects for names,sec,pos,n in o.functions() for name in names}
        name, = [s for s in funcs if "ExchangeOnly" in s and "9serialize" in s]
        o,sec,pos,n = funcs[name]
        body = o.body(sec,pos,n)[0]
        fields, targets = [], []
        for k,(ty,sym,add) in sorted(o.relocations(sec).items()):
            off = k-pos
            require(0 <= off <= n-4 and ty in (2,4,9) and add == -4 and
                    body[off:off+4] == bytes(4), name)
            fields.append(dict(offset=off,kind=ty,width=4,addend=add))
            token = o.symbol(sym)
            data = dict(symbol=token)
            if ty == 2:
                q,index = (o,sym) if o.syms[sym][2] else next(
                    (r,i) for r in objects for i,a in enumerate(r.syms) if a[2] and r.symbol(i)==token)
                _,_,idx,start,size = q.syms[index]
                if start in q.relocations(idx):
                    size,line,col = struct.unpack_from("<QII",q.section(idx),start+8)
                    kind,fn,delta = q.relocations(idx)[start]
                    _,_,file_sec,p,_ = q.syms[fn]
                    path = q.section(file_sec)[p+delta:p+delta+size].decode()
                    require(kind == 1 and "/serde_json-" in path and path.endswith("/src/ser.rs"), "site")
                    data.update(site=f"ser.rs:{line}:{col}")
                else:
                    data.update(literal=q.section(idx)[start:start+size].hex())
            if ty == 4:
                r,s,p,l = funcs[token]
                b = r.body(s,p,l)[0]
                data.update(size=l,sha256=sha(b),fields=sorted(k-p for k in r.relocations(s)))
                if "do_reserve_and_handle" in token:
                    data.update(body=b.hex())
            targets.append(data)
        return body,dict(symbol=name,offset=0,length=n,sha256=sha(body),unwind=o.frame(sec,pos),
                         relocations=fields,targets=targets)


def run(write):
    t = Target()
    require(sha(t.data) == SHA, SHA)
    plain = INPUTS[0].read_text()
    src = plain.replace("PrettyFormatter::new()","Wrapped(PrettyFormatter::new())").replace(
        "PrettyFormatter>>","Wrapped>>") + "\n" + INPUTS[-1].read_text()
    print(SHA)
    print("rustc +1.95.0",*FLAGS,sha(src.encode()))
    code,m = build(src)
    require((code,m) == build(src), "two builds")
    native = t.body(VA)
    fields = m["relocations"]
    result = compare(code,native,fields)
    require(result["relocation_qualified"],result)
    print(len(code),"raw",result["raw_equal_bytes"],"outside RELA",result["non_relocation_bytes"])
    peers = [v for v,f in t.fdes.items() if f["end"]-v == len(code)]
    hits = [v for v in peers if compare(code,t.body(v),fields)["relocation_qualified"]]
    print("same-size",len(peers),"hits",list(map(hex,hits)))
    require(hits == [VA], hits)
    frame = uw.Image(t.data).frame(VA)
    require(not uw.differences(m["unwind"],frame),"CFI")
    require("range" in uw.differences(dict(m["unwind"],range=len(code)-1),frame),"range control")
    edges = refs(t,VA,native)
    require(sorted(edges) == [r["offset"] for r in fields],"coverage")
    placed, bindings = bytearray(code), []
    for r,data,dst in zip(fields,m["targets"],EDGES,strict=True):
        off = r["offset"]
        ins,actual = edges[off]
        require(actual == dst,hex(actual))
        info = dict(address=hex(dst),site=hex(ins.address))
        if dst in (KEY,MSG):
            text = bytes.fromhex(data["literal"])
            require(r["kind"] == 2 and len(text) == (8 if dst == KEY else 40)
                    and text == t.read(dst,len(text)), "literal")
            print(hex(dst),text.decode())
        elif dst in SITES:
            require(r["kind"] == 2 and data["site"] == location(t,dst) == SITES[dst], "site")
            print(hex(dst),data["site"])
        elif dst in PANICS:
            token,entry = PANICS[dst]
            require(r["kind"] == 9 and token in data["symbol"] and t.relative[dst] == entry
                    and entry in t.fdes,"panic slot")
            info["relative"] = hex(entry)
        else:
            require(r["kind"] == 4 and CALLS[dst] in data["symbol"] and ins.mnemonic == "call","helper")
            info["native_length"] = len(t.body(dst))
            if dst == 0x231e050:
                masked = bytearray(t.body(dst))
                require(sorted(refs(t,dst,masked)) == data["fields"], "reserve fields")
                for k in data["fields"]:
                    masked[k:k+4] = bytes(4)
                require(masked.hex() == data["body"], "reserve body")
            print(hex(dst),"helper size",data["size"],"target",info["native_length"])
        bindings.append(info)
        struct.pack_into("<i",placed,off,dst-VA-off-4)
        bad = bytearray(native)
        bad[off] ^= 1
        require(compare(code,bad,fields)["relocation_qualified"] and
                refs(t,VA,bad)[off][1] != dst,"edge control")
    require(placed == native,"placement")
    require(not compare(bytes([code[0]^1])+code[1:],native,fields)["relocation_qualified"],"opcode")
    calls = [ins.address for ins,dst in refs(t,CALLER,t.body(CALLER)).values() if dst == VA]
    require(calls == [0x26a2e7b],calls)
    record = dict(start=VA,end=VA+len(native),fde=t.fdes[VA]["fde"],unwind=frame,
                  source_body_sha256=sha(code),target_body_sha256=sha(native),
                  equal_size=peers,hits=hits,bindings=bindings,comparison=result)
    doc = dict(target_sha256=SHA,models=[m],records=[record],
               caller=dict(start=CALLER,calls=calls,sha256=sha(t.body(CALLER))),
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in INPUTS})
    raw = bytearray(code)
    for label,variant in [("wrong key",src.replace(" exchange:"," exchAnge:")),("plain formatter",plain)]:
        b,control = build(variant)
        equal = len(b) == len(native) and compare(b,native,control["relocations"])["relocation_qualified"]
        if label == "wrong key":
            require(equal and bytes.fromhex(control["targets"][0]["literal"]) != t.read(KEY,8),"key control")
        else:
            require(not equal,label)
        print("rejected",label,len(b),"text",equal)
        doc["models"].append(dict(control,offset=len(raw),control=label))
        raw.extend(b)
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

"""#3929, static node 115 pretty JSON struct variant fields."""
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
WINDOW_PREFIX = "node115-pretty-liquidator-mode-"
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
        specialize(ROOT,tmp)
        env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
        cmd = ["cargo","+1.95.0"]
        opts = ["--offline","--locked","-j2","--manifest-path",str(tmp/"Cargo.toml")]
        if test:
            subprocess.run(cmd+["test"]+opts,env=env,check=True)
        subprocess.run(cmd+["rustc"]+opts+["--release","--","-Ccodegen-units=2","-Cllvm-args=-import-instr-limit=100"],env=env,check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("pretty_tag_probe-*.pretty_tag_probe.*.rcgu.o")):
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



def specialize(root, tmp):
    # Preserve the panic line numbers and edit only compiler attributes in work/.
    sources = [
        ("serde_core-1.0.229", "src/ser/mod.rs", {1855: "always"}),
        ("serde_json-1.0.154", "src/ser.rs", {
            135: "always", 142: "always", 620: "never", 646: "always", 692: "always",
            738: "always", 1644: "always", 1655: "always", 2079: "never",
        }),
    ]
    for name, rel, attrs in sources:
        dest = tmp / name
        shutil.copytree(root / "src/node-runtime/vendor" / name, dest)
        path = dest / rel
        lines = path.read_text(encoding="utf-8").splitlines(True)
        for number, attr in attrs.items():
            i = number - 1
            require("fn " in lines[i], "vendor version")
            hint = f"#[inline({attr})]"
            if "#[inline]" in lines[i-1]:
                lines[i-1] = lines[i-1].replace("#[inline]", hint)
            else:
                lines[i] = hint + " " + lines[i]
        path.write_text("".join(lines), encoding="utf-8")



    impl = tmp / "serde_core-1.0.229/src/ser/impls.rs"
    lines = impl.read_text(encoding="utf-8").splitlines(True)
    require(lines[102].strip()=="#[inline]", "Option version")
    lines[102] = lines[102].replace("inline","inline(always)")
    impl.write_text("".join(lines), encoding="utf-8")



RESERVE, PANIC, KEY = 0x43bd910, 0x64df730, 0x4713ba0
FIELD, MODE, ESCAPE = 0x47323c0, 0x44a2430, 0x46708b0
ROLES = {RESERVE:"do_reserve_and_handle", PANIC:"core::panicking::panic", KEY:"serialize_key",
         MODE:"payload::Mode", ESCAPE:"format_escaped_str_contents"}
KEYS = {0x7da15e:b"m",0x7d0ea0:b"x",0x7d0bd9:b"e",0x7d0ea1:b"d",
        0x7db8e6:b"internal error: entered unreachable code"}
DESTS = {FIELD:[0x7da15e,KEY,MODE,0x7db8e6,0x6494348,PANIC,0x7db8e6,0x6493ad0,PANIC,RESERVE,RESERVE],
         MODE:[0x7d0ea0,0x7d0bd9,0x7d0ea1,ESCAPE,RESERVE,RESERVE,RESERVE,RESERVE]}


def incoming(t):
    start,end = 0x46b9320,0x46bae39
    require(t.fde[start]==end,"caller")
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins = {a:(n,m,o) for a,n,m,o in md.disasm_lite(t.read(start,end-start),start)}
    require(sum(i[0] for i in ins.values())==end-start,"decode")
    load,call = 0x46b978b,0x46b97d8
    literal = load+7+struct.unpack("<i",t.read(load+3,4))[0]
    require(ins[load][1]=="lea" and literal==0x7da318 and t.read(literal,2)==b"HH","tag")
    require(ins[0x46b9795][2]=="ecx, 2" and ins[0x46b979a][2]=="r8d, 4","counts")
    require(ins[0x46b97a0]==(5,"call","0x4593400"),"variant")
    require(ins[0x46b97b1][2]=="rsi, [rbx + 0x48]" and ins[call]==(5,"call",hex(FIELD)),"mode field")
    return dict(caller=hex(start),tag=hex(literal),site=hex(call),context_hex=t.read(load,call+5-load).hex())


def data_binding(t,obj,symbol,dest):
    if dest in KEYS:
        (_,_,sec,off,_), = [x for x in obj.syms if x[0]==symbol and x[2]]
        p = obj.sh[sec][4]+off
        value = KEYS[dest]
        require(obj.b[p:p+len(value)]==t.read(dest,len(value))==value,"literal")
        return dict(literal=value.decode())
    path,row,col = obj.location(symbol)
    target,line,column = t.location(dest)
    require(path.endswith("serde_json-1.0.154/src/ser.rs") and target.endswith("z_vendor/serde_json/src/ser.rs")
            and (row,col)==(line,column),"Location")
    return dict(line=line,column=column)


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
        for (q,k,a,sym),dest in zip(ops,DESTS[start],strict=True):
            def resolve(b):
                return start+q+4+struct.unpack_from("<i",b,q)[0]
            require(resolve(target)==dest,"destination")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
            item = dict(dest=hex(dest),operand=target[q:q+4].hex())
            require(code[q:q+4]==bytes(4) and a==-4,"object field")
            if k==2:
                item.update(data_binding(t,obj,sym,dest))
            else:
                require(a==-4 and ROLES[dest] in dem[sym],"role")
                item.update(symbol=dem[sym])
                if dest==PANIC:
                    require(k==9 and t.rela[dest]==(8,0,0x1680e60) and 0x1680e60 in t.fde,"panic")
                    item["resolved"] = "0x1680e60"
                else:
                    require(k==4 and target[q-1]==232 and dest in t.fde,"PLT32")
                    role = dest
                    require(bindings.setdefault(sym,role)==role,"inconsistent symbol")
                    if dest not in DESTS and hex(dest) not in helpers:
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


    row = ledger[FIELD]
    require(row[1:4]==["0x47324e3","291",""] and not row[-1] and t.fde[FIELD]==FIELD+291,"ledger")
    fn, = [f for f in funcs if dem[f[0]].startswith("pretty_tag_probe::mode::")]
    child, = [f for f in funcs if f[0]==fn[2][2][3]]
    record = inspect(FIELD,fn)
    mode = inspect(MODE,child)
    record.update(source_offset=0,refs=callers,probe="optional liquidator mode")
    mode.update(source_hex=child[1].hex())
    # The x and d variants are adjacent bytes in the node, but select distinct strings.
    obj = reader.Object(child[3])
    try:
        data_binding(t,obj,child[2][0][3],0x7d0ea1)
    except ValueError as e:
        require(str(e)=="literal","wrong rejection")
    else:
        raise ValueError("swapped mode accepted")
    return fn[1],dict(work_item="RE-001",target_sha256=reader.SHA,records=[record],mode=mode,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="foundation",
            dependency="vendored-crates",start=va,end=end,label=f"serde_json pretty SerializeStructVariant field {r['probe']} ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154",
            boundary_basis="Complete .text FDE with dispatch calls, key and value operands and reviewed unwind",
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

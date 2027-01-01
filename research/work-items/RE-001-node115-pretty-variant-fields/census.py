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
WINDOW_PREFIX = "node115-pretty-variant-fields-"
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
        subprocess.run(cmd+["build"]+opts+["--release"],env=env,check=True)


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
        lines = path.read_text().splitlines(True)
        for number, attr in attrs.items():
            i = number - 1
            require("fn " in lines[i], "vendor version")
            hint = f"#[inline({attr})]"
            if "#[inline]" in lines[i-1]:
                lines[i-1] = lines[i-1].replace("#[inline]", hint)
            else:
                lines[i] = hint + " " + lines[i]
        path.write_text("".join(lines))


RESERVE, MEMCPY, PANIC = 0x43bd910, 0x64df508, 0x64df730
ADD, SUB = 0x64df520, 0x64df848
KEY, ESCAPE = 0x4713ba0, 0x46708b0
TIMESTAMP, INTEGER, SHORT = 0x4301950, 0x46ef580, 0x46ef430
ROLES = {RESERVE:"do_reserve_and_handle", MEMCPY:"memcpy",
         PANIC:"core::panicking::panic", ADD:"panic_const_add_overflow", SUB:"panic_const_sub_overflow",
         KEY:"serialize_key", ESCAPE:"format_escaped_str_contents",
         TIMESTAMP:"itoa::private::Sealed for u64", INTEGER:"itoa::private::Sealed for u64",
         SHORT:"itoa::private::Sealed for u32"}
# Each row gives the probe function, key (zero means caller supplied), value helper,
# and direct call sites. Caller-supplied keys follow the site in serialization order.
ROWS = {
    0x4732280: ("time",0x7d9f88,TIMESTAMP,[0x46b9517,0x46b9acf,0x46ba262],[]),
    0x4732810: ("amount",0x7d9f99,SHORT,[0x46b9cf7],[]),
    0x4732d20: ("text",0x7d9f88,ESCAPE,[0x46ba155,0x46bae1d],[]),
    0x4733610: ("number",0,INTEGER,[0x46b9c6f,0x46ba981],["r","s"]),
    0x4733800: ("limit",0x7da15e,INTEGER,[0x46bab75],[]),
    0x4733ea0: ("code",0x7d9f97,ESCAPE,[0x46b9a20],[]),
    0x47340e0: ("flag",0,None,[0x46b706e,0x46ba285,0x46ba902,0x46ba96e],["s","a","e","i"]),
    0x4734230: ("label",0,ESCAPE,[0x46b95ce,0x46b95f5,0x46b9e35,0x46ba631,0x46ba658],["q","i","scale","d","m"]),
    0x4734530: ("number",0,INTEGER,[0x46b6a22,0x46b9f83,0x46b9f96,0x46ba328,0x46ba615,0x46ba8ef],
                ["w","t","u","o","o","a"]),
}
KEYS = {0x7d9f88:b"t",0x7d9f99:b"a",0x7da15e:b"m",0x7d9f97:b"c"}
DESTS = {}
for va,(_,key,helper,_,_) in ROWS.items():
    numeric = helper in (TIMESTAMP,INTEGER,SHORT)
    DESTS[va] = (([key] if key else [])+[KEY]+([helper] if helper else [])+([MEMCPY] if numeric else [])
                 +[0x7db8e6,0x6494348,PANIC,0x7db8e6,0x6493ad0,PANIC]+[RESERVE]*(2 if numeric else 3))
for va, digits, loc in [(TIMESTAMP,0x7c9625,0x6484180),(INTEGER,0x7d9d8e,0x64937a0),(SHORT,0x7d9d8e,0x6493788)]:
    DESTS[va] = [digits]*3+[loc,SUB,loc,ADD]


def incoming(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = {va:[] for va in ROWS}
    for start,end in [(0x46b68e0,0x46b735b),(0x46b9320,0x46bae39)]:
        require(t.fde[start]==end,"caller FDE")
        ins = list(md.disasm_lite(t.read(start,end-start),start))
        require(sum(i[1] for i in ins)==end-start,"caller decode")
        for i,(a,n,m,o) in enumerate(ins):
            if m!="call" or not o.startswith("0x") or int(o,16) not in ROWS:
                continue
            va = int(o,16)
            name,key,_,sites,labels = ROWS[va]
            require(n==5 and a==sites[len(refs[va])],"call site")
            prev = ins[i-5:i]
            desc = dict(caller=hex(start),site=hex(a),context_start=hex(prev[0][0]),
                        context_hex=t.read(prev[0][0],a+5-prev[0][0]).hex())
            if not key:
                label = labels[len(refs[va])]
                load = next(p for p,size,mn,op in reversed(prev) if mn=="lea" and op.startswith("rsi, [rip"))
                key = load+7+struct.unpack("<i",t.read(load+3,4))[0]
                require(t.read(key,len(label))==label.encode(),"caller key")
                if name=="label":
                    require(any(mn=="mov" and op==f"edx, {len(label)}" for _,_,mn,op in prev),"key length")
                desc.update(key=label,lea=hex(load),literal=hex(key))
            refs[va].append(desc)
    require(all(len(v)==len(ROWS[k][3]) for k,v in refs.items()),"missing caller")
    return refs


def data_binding(t,obj,symbol,dest):
    if dest in KEYS or dest==0x7db8e6 or dest in (0x7c9625,0x7d9d8e):
        (_,_,sec,off,_), = [x for x in obj.syms if x[0]==symbol and x[2]]
        p = obj.sh[sec][4]+off
        value = KEYS.get(dest,b"internal error: entered unreachable code")
        if dest in (0x7c9625,0x7d9d8e):
            value = "".join(f"{i:02}" for i in range(100)).encode()
        require(obj.b[p:p+len(value)]==t.read(dest,len(value))==value,"literal")
        return dict(literal=value.decode())
    path,row,col = obj.location(symbol)
    target,line,column = t.location(dest)
    probe, node = ("itoa-1.0.11/src/lib.rs","itoa/src/lib.rs") if dest in (0x6484180,0x64937a0,0x6493788) else (
        "serde_json-1.0.154/src/ser.rs","serde_json/src/ser.rs")
    require(path.endswith(probe) and target.endswith("z_vendor/"+node) and (row,col)==(line,column),"Location")
    return dict(path=node,line=line,column=column)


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
                if dest in (MEMCPY,PANIC,ADD,SUB):
                    require(k==9,"GOTPCREL")
                    if dest in (PANIC,ADD,SUB):
                        panic = {PANIC:0x1680e60,ADD:0x1681da0,SUB:0x1681e40}[dest]
                        require(t.rela[dest]==(8,0,panic) and panic in t.fde,"panic")
                        item["resolved"] = hex(panic)
                    else:
                        require(t.rela[dest]==(6,7,0) and t.dyn(7)=="memcpy","memcpy")
                else:
                    require(k==4 and target[q-1]==232 and dest in t.fde,"PLT32")
                    role = INTEGER if dest==TIMESTAMP else dest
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

    offsets = {}
    for va,(name,key,helper,_,_) in ROWS.items():
        row = ledger[va]
        end = t.fde[va]
        require(row[1:4]==[hex(end),str(end-va),""] and not row[-1],"ledger")
        fn, = [f for f in funcs if dem[f[0]].startswith("pretty_tag_probe::"+name+"::")]
        record = inspect(va,fn)
        if name not in offsets:
            offsets[name] = len(bodies)
            bodies += fn[1]
        record.update(source_offset=offsets[name],refs=callers[va],probe=name)
        if helper in (TIMESTAMP,INTEGER,SHORT) and hex(helper) not in helpers:
            child, = [f for f in funcs if f[0]==fn[2][2 if key else 1][3]]
            helpers[hex(helper)] = dict(inspect(helper,child),source_hex=child[1].hex())
        records.append(record)
    require([b["dest"] for b in records[3]["bindings"]]==[b["dest"] for b in records[-1]["bindings"]],"twin")
    require(len(offsets)==8 and len(records)==9,"unique probe count")
    # Two unlinked code buffers coincide, but the constant targets differ.
    try:
        inspect(0x4732d20,next(f for f in funcs if dem[f[0]].startswith("pretty_tag_probe::code::")))
    except ValueError as e:
        require(str(e)=="literal","wrong rejection")
    else:
        raise ValueError("swapped t/c accepted")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if not r["target_body_sha256"]: raise ValueError("empty target sha")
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

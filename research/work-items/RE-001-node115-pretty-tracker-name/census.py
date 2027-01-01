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
WINDOW_PREFIX = "node115-pretty-tracker-name-"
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
    # Preserve the panic line numbers and install a lazy string extension only in work/.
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
        if name.startswith("serde_core"):
            at = 720
            extension = """#[doc(hidden)]
                fn serialize_deferred_str(self, name: impl FnOnce() -> &'static str) -> Result<Self::Ok, Self::Error> {
                    self.serialize_str(name())
                }"""
        else:
            at = 192
            extension = """#[inline(always)]
                fn serialize_deferred_str(self, name: impl FnOnce() -> &'static str) -> Result<()> {
                    deferred(&mut self.writer, &mut self.formatter, name).map_err(Error::io)
                }"""
            lines.append("\n" + (HERE / "src/deferred.rs").read_text())
        require(not lines[at].strip(), "insertion point")
        lines[at] = " ".join(extension.split()) + "\n"
        path.write_text("".join(lines))



RESERVE, PANIC, KEY, ESCAPE = 0x43bd910, 0x64df730, 0x4713ba0, 0x46708b0
ROLES = {RESERVE:"do_reserve_and_handle", PANIC:"core::panicking::panic", KEY:"serialize_key",
         ESCAPE:"format_escaped_str_contents"}
TRACKER, TABLE = 0x4732eb0, 0x64944a0
KEYS = {0x7da15a:b"n",0x7db8e6:b"internal error: entered unreachable code"}
DESTS = {TRACKER:[0x7da15a, KEY, TABLE, ESCAPE, 0x7db8e6, 0x6494348, PANIC,
                  0x7db8e6, 0x6493ad0, PANIC, RESERVE, RESERVE, RESERVE]}


def incoming(t):
    start,end = 0x46b9320,0x46bae39
    require(t.fde[start]==end,"caller")
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins = {a-start:(n,m,o) for a,n,m,o in md.disasm_lite(t.read(start,end-start),start)}
    require(sum(i[0] for i in ins.values())==end-start,"decode")
    def literal(i, label, reg):
        load = start+i
        addr = load+7+struct.unpack("<i",t.read(load+3,4))[0]
        require(ins[i][1]=="lea" and ins[i][2].startswith(reg+", [rip"),"literal load")
        require(t.read(addr,len(label))==label.encode(),"label")
        return dict(site=hex(load),literal=hex(addr),text=label)
    require(ins[0x24d][2]=="ecx, 2" and ins[0x252][2]=="r8d, 3" and
            ins[0x258]==(5,"call","0x4593400"), "begin")
    require(ins[0x287]==(3,"mov","esi, dword ptr [rbx + 0x38]"), "value")
    require([a for a,v in ins.items() if v==(5,"call",hex(TRACKER))]==[0x292],"call")
    require(ins[0x2ae]==ins[0x2d5]==(5,"call","0x4734230"),"decimal fields")
    return {TRACKER:[dict(site=hex(start+0x292),tag=literal(0x243,"XX","rdx"),
                     next_keys=[literal(0x29f,"q","rsi"),literal(0x2c4,"i","rsi")],
                     context_hex=t.read(start+0x243,0x2da-0x243).hex())]}


def table(t, obj, symbol, letters):
    (_,kind,section,base,size), = [s for s in obj.syms if s[0]==symbol]
    if kind == 3:
        (_,kind,section,base,size), = [s for s in obj.syms if s[2]==section and s[1]==1]
    require((kind,base,size)==(1,0,32) and obj.sh[section][5]==32,"table size")
    rows = []
    for i, ((q,k,a,j),addr,letter) in enumerate(zip(sorted(obj.rela[section]),
            (0x7da15d,0x7da15f,0x7d9f89,0x7d9f99), letters, strict=True)):
        require((q,k,a)==(8*i,1,0),"R_X86_64_64")
        _,_,sec,off,_ = obj.syms[j]
        pos = obj.sh[sec][4]+off
        require(off < obj.sh[sec][5] and t.rela[TABLE+q]==(8,0,addr),"R_X86_64_RELATIVE")
        require(obj.b[pos:pos+1]==t.read(addr,1)==letter.encode(),"tag")
        rows.append(dict(offset=q,object_kind=k,target_kind=8,va=hex(addr),text=letter))
    return rows


def data_binding(t,obj,symbol,dest):
    if dest == TABLE:
        rows = table(t,obj,symbol,"dvla")
        try:
            table(t,obj,symbol,"vdla")
        except ValueError as e:
            require(str(e)=="tag","wrong table rejection")
        else:
            raise ValueError("swapped tags accepted")
        return dict(tags=rows)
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


    for va,name in [(TRACKER,"tracker")]:
        row = ledger[va]
        end = t.fde[va]
        require(row[1:4]==[hex(end),str(end-va),""] and not row[-1],"ledger")
        fn, = [f for f in funcs if dem[f[0]].startswith("pretty_tag_probe::"+name+"::")]
        record = inspect(va,fn)
        record.update(source_offset=len(bodies),refs=callers[va],probe=name)
        bodies += fn[1]
        records.append(record)
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if r["source_offset"] < 0: raise ValueError("negative source offset")
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="foundation",
            dependency="vendored-crates",start=va,end=end,label=f"serde_json pretty SerializeStructVariant field {r['probe']} ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154 with deferred string probe",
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

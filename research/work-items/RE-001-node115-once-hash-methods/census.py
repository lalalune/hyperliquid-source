"""#3929, static node 115 Alloy OnceLock methods."""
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
WINDOW_PREFIX = "node115-once-hash-methods-"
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


# tag, signature offset, initializer, table, FnOnce shim, closure, hash, caller, site
DISPATCH = 0x3ef3cc0
TABLE = 0x7bec40
FAMILIES = [
    (1,160,0x43503e6,0x64874d0,0x4354480,0x434fc70,0x432a100,0x3ef3bd0,0x3ef3c99),
    (2,176,0x435042f,0x64874f8,0x4354420,0x434fdd0,0x4329d90,0x3ef3bd0,0x3ef3c43),
    (3,208,0x4350553,0x6487638,0x4354220,0x434fd20,0x43296b0,0x3ef3bd0,0x3ef3c6c),
    (None,224,0x43502c2,0x64876b0,0x43542c0,0x434fcd0,DISPATCH,0x3ef3d40,0x3ef42dd),
]


def build(root):
    import shutil
    import tempfile
    require(not root.exists(), "fresh build directory")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        for entry in ("Cargo.toml","Cargo.lock","src/main.rs","uses/Cargo.toml","uses/src/lib.rs"):
            path = Path(tmp)/entry
            path.parent.mkdir(exist_ok=True)
            shutil.copyfile(HERE/("Cargo.toml.in" if entry=="Cargo.toml" else entry),path)
        subprocess.run(["cargo","+1.95.0","build","--offline","--locked","--release","-j4"],
                       cwd=tmp,check=True,env=dict(os.environ,CARGO_TARGET_DIR=str(root.resolve()),
                       RUSTFLAGS="-C save-temps",CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1"))


def resolve(base, buf, pos):
    if pos < 0 or pos + 4 > len(buf):
        raise ValueError('truncated rel32 operand')
    return base + pos + 4 + struct.unpack_from("<i", buf, pos)[0]


def check(path):
    t = reader.Target()
    frames = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(row[0],16):row for row in csv.reader(f,delimiter="\t") if row[0].startswith("0x")}
    file, = (path/"release/deps").glob("alloy_signed_hash_probe-*.uses-*.rcgu.o")
    obj = reader.Object(file.read_bytes())
    funcs = {n:(b,ops) for n,b,ops in obj.functions()}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = bytearray()
    records, support = [], []
    dispatch = t.read(DISPATCH,t.fde[DISPATCH]-DISPATCH)
    require(len(dispatch)==115 and resolve(DISPATCH,dispatch,14)==TABLE, "typed dispatch")
    arms = [TABLE+i for i in struct.unpack("<5i",t.read(TABLE,20))]
    require(arms==[DISPATCH+i for i in (27,97,61,79,43)],"jump table")

    def record(va,sym,first,initializer=False):
        code,ops = funcs[sym]
        require(t.fde[va]==va+len(code),"extent")
        raw = t.read(va,len(code))
        masks = fields(ops)
        result = compare(code,raw,masks)
        require(result["relocation_qualified"],"comparison")
        fixed = set(range(len(code)))
        loc,slot,dest = (0x64874b8,0x64df9f0,0x5c87d50) if initializer else (0x64876d8,0x64df830,0x1680c10)
        require([k for _,k,_,_ in ops]==[2 if initializer else 4,2,9],"relocation kinds")
        links = []
        for (q,k,a,s),ref in zip(ops,[first,loc,slot],strict=True):
            require(a==-4 and code[q:q+4]==bytes(4),"addend")
            fixed.difference_update(range(q,q+4))
            require(resolve(va,raw,q)==ref,"destination")
            bad = bytearray(raw)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(va,bad,q)!=ref,"operand control")
            links.append(dict(symbol=s,operand=raw[q:q+4].hex(),destination=hex(ref)))
        location = obj.location(ops[1][-1])
        require(location==t.location(loc) and location[0].endswith("/library/std/src/sync/once.rs")
                and location[1:]==[219,20 if initializer else 49],"std Location")
        require(t.rela[slot]==(8,0,dest) and dest in t.fde,"GOT")
        require(("Once4call" if initializer else "unwrap_failed") in ops[2][-1],"GOT symbol")
        require(len(fixed)==len(code)-12,"distinct fields")
        for i in fixed:
            bad = bytearray(raw)
            bad[i] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"],"stable control")
        return dict(start=va,end=t.fde[va],symbol=sym,source_body_sha256=sha(code),target_hex=raw.hex(),
                    target_body_sha256=sha(raw),relocations=masks,bindings=links,comparison=result,
                    location=location,got_target=hex(dest),frame=frame(obj.b,sym,frames.frame(va)))

    for tag,offset,init,table,shim,closure,callee,caller,site in FAMILIES:
        raw = t.read(caller,t.fde[caller]-caller)
        ins = {v:(n,m) for v,n,m,_ in md.disasm_lite(raw,caller)}
        require(sum(n for n,_ in ins.values())==len(raw) and ins[site]==(5,"call")
                and resolve(caller,raw,site+1-caller)==init,"initialize caller")
        if tag:
            p = arms[tag]-DISPATCH
            require(dispatch[p+3:p+9]==b"\xb9"+struct.pack("<I",tag)+b"\xe8"
                    and resolve(DISPATCH,dispatch,p+9)==callee,"hash dispatch arm")
        header = struct.pack("<QQQ",0,8,8)
        require(t.read(table,24)==header and table not in t.rela,"target header")
        slots = [t.rela[table+i] for i in (24,32)]
        require(slots==[(8,0,shim),(8,0,closure)] and slots!=slots[::-1],"RELATIVE method slots")
        choices = []
        for name,(code,ops) in funcs.items():
            if "OnceLock" not in name or "initialize" not in name or len(code)!=73:
                continue
            vt = ops[0][-1]
            (sc,), = [(sc,) for n,_,sc,v,_ in obj.syms if n==vt and v==0 and 0<sc<len(obj.sh)]
            at = obj.sh[sc][4]
            require(obj.sh[sc][5]==40 and obj.b[at:at+40]==header+bytes(16),"compiler vtable")
            require([(q,k,a) for q,k,a,_ in obj.rela[sc]]==[(24,1,0),(32,1,0)],"ABS64 slots")
            methods = [obj.callee(k,a,s).removeprefix(".text.") for _,k,a,s in obj.rela[sc]]
            if all(struct.unpack_from("<I",funcs[n][0],30)[0]==offset for n in methods):
                choices.append((name,methods))
        (name,methods), = choices
        require("vtable.shim" in methods[0] and "call_once_force" in methods[1],"method roles")
        require(funcs[methods[0]]==funcs[methods[1]],"compiler twins")
        init_record = record(init,name,table,True)
        init_record.update(source_hex=funcs[name][0].hex(),caller=hex(caller),caller_end=hex(t.fde[caller]),
                           site=hex(site),context=t.read(site-16,21).hex(),table=hex(table),
                           header_hex=header.hex(),slots=slots,methods=methods)
        support.append(init_record)
        source_offset = len(body)
        body.extend(funcs[methods[0]][0])
        for i,(va,sym) in enumerate(zip((shim,closure),methods)):
            code,ops = funcs[sym]
            q,k,a,hash_name = ops[0]
            require("tx_hash_with_type" in hash_name and code[q-1]==232,"hash call")
            if tag:
                require(q==43 and struct.unpack_from("<I",code,38)[0]==tag,"hash tag")
            else:
                require(q==38 and "EthereumTypedTransaction" in hash_name,"typed transaction")
            r = record(va,sym,callee)
            r.update(tag=tag,signature_offset=offset,slot=hex(table+24+8*i),initializer=hex(init),
                     source_offset=source_offset,hash_target_length=t.fde[callee]-callee,
                     hash_probe_length=len(funcs[hash_name][0]))
            row = ledger[va]
            require(row[1:4]==[hex(t.fde[va]),str(len(code)),""],"ledger extent")
            if va==0x434fdd0:
                require(row[-1]=="dependency:rust-std","attributed control")
                support.append(r)
            else:
                require(not row[-1],"residual")
                records.append(r)
    require(len(records)==7 and len(body)==323,"unique bytes")
    return bytes(body),dict(work_item="RE-001",target_sha256=reader.SHA,records=records,
                            support=support,dispatch=hex(DISPATCH),dispatch_hex=dispatch.hex(),
                            table=hex(TABLE),jump_table_hex=t.read(TABLE,20).hex())
def build_delta(records,bodies_sha,census_sha):
    ev,src = REL+"/census.json",REL+"/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component="foundation",dependency="vendored-crates",start=va,end=end,
            label=f"Alloy Signed hash OnceLock method ({va:#x})",
            source_kind="Rust 1.95.0 ThinLTO alloy-consensus 2.1.1",
            boundary_basis="Complete .text FDE with decoded initializer caller, RELATIVE slot and matched CFA",
            target_body_sha256=r["target_body_sha256"],evidence=ev,
            source=dict(path=src,encoding="binary",offset=r["source_offset"],length=end-va,body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build_root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.build:
        for sub in ("first","second"):
            build(args.build_root/sub)
    code, doc = check(args.build_root/"first")
    require((code,doc)==check(args.build_root/"second"),"repeat")
    for name,data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,name)
        print(sha(data),name)
    for r in doc["records"]:
        print(hex(r["start"]),r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])

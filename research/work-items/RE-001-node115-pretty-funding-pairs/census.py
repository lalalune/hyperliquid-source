"""#3929, static node 115 JSON funding maps, events and fee entry."""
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
WINDOW_PREFIX = "node115-pretty-funding-pairs-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, compact):
    import os
    import tempfile
    require(not path.exists(), "use a fresh target directory")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE/"Cargo.toml.in", tmp/"Cargo.toml")
        shutil.copyfile(HERE/"Cargo.lock", tmp/"Cargo.lock")
        shutil.copytree(HERE/"src", tmp/"src")
        if compact:
            shutil.copyfile(HERE/"compact.rs",tmp/"src/main.rs")
        specialize(ROOT,tmp,compact)
        env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-C save-temps")
        cmd = ["cargo","+1.95.0"]
        opts = ["--offline","--locked","-j2","--manifest-path",str(tmp/"Cargo.toml")]
        subprocess.run(cmd+["rustc"]+opts+["--release","--","-Ccodegen-units=16"],env=env,check=True)


def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]



def specialize(root,tmp,compact):
    # Only inlining hints in isolated copies. The measured serde_json
    # panic lines precede the new escape helper attribute.
    for base,crate,rel in [
        ("node-runtime","serde_json-1.0.154","src/ser.rs"),
        ("node115-db","ruint-1.21.1","src/support/serde.rs"),
    ]:
        dest = tmp/crate
        shutil.copytree(root/"src"/base/"vendor"/crate,dest)
        path = dest/rel
        lines = path.read_text().splitlines(keepends=True)
        if base=="node-runtime":
            for i,name in ([] if compact else [(490,"serialize_element"),(619,"serialize_key")]):
                require(lines[i-1].strip()=="#[inline]" and name in lines[i],"serde_json version")
                lines[i-1]="    #[inline(never)]\n"
            require("fn format_escaped_str_contents" in lines[2078],"escape helper")
            lines.insert(2078,"#[inline(never)]\n")
        else:
            for i in ([] if compact else [57,27,18]):
                require(lines[i-1].strip().startswith("fn serialize"),"ruint version")
                lines.insert(i-1,"    #[inline(always)]\n")
        path.write_text("".join(lines))


IMPACT, FUNDING, FEE = 0x4ffbce0,0x502c2a0,0x50750d0
RESERVE = 0x5963a10
PANIC = [0x91c251,0x64a1f00,0x64df730]
SEQ = [0x64df508]+[RESERVE]*3+PANIC+[RESERVE]*2+[0x64a1e58,0x64df520,0x64a1e88,0x64df848]
EVENTS = 0x506f0e0
TARGETS = {
    EVENTS: ("serialize_entry",(0x51ce519,),
             [0x50a3510,0x51cccc0,0x51cccc0,RESERVE,0x91c251,0x64a1ea0,0x64df730]+[RESERVE]*6),
    IMPACT: ("collect_seq",(0x5b00bb3,),[0x510d930]+SEQ),
    FUNDING: ("collect_seq",(0x5099735,),[0x510d4b0]+SEQ),
    FEE: ("serialize_entry",(0x5b628e9,0x5b62bca,0x5b62e76),
          [0x510d230,0x4f00530,0x91c251,0x64a1eb8,0x64df730,RESERVE]),
}
TEXT = {0x91c251:b"internal error: entered unreachable code"}
LOC = {0x64a1ea0:(641,42),0x64a1f00:(524,42),0x64a1eb8:(664,42),0x64a1e58:(1979,9),0x64a1e88:(1989,9)}
SLOTS = {0x64df848:("panic_const_sub_overflow",8,0,23600704),
         0x64df520:("panic_const_add_overflow",8,0,23600544),
         0x64df730:("panicking5panic",8,0,23596640),0x64df508:("memcpy",6,7,0)}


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
    def key(va,load,length,addr,value):
        b = t.read(load,7)
        require(b[:3]==bytes.fromhex("488d35") and load+7+struct.unpack_from("<i",b,3)[0]==addr
                and t.read(length,5)==b"\xba"+struct.pack("<I",len(value))
                and t.read(addr,len(value))==value,"field name")
        found[va].append(dict(load=hex(load),length_site=hex(length),address=hex(addr),key=value.decode()))
    key(IMPACT,0x5b00b5e,0x5b00b6a,0x93e64c,b"override_impact_usd")
    found[IMPACT].append(caller(0x5b00b6f,0x510d230))
    for offset,addr,value,call in [
        (0x1ae,0x93e69e,b"perp_to_funding_multiplier",0x1bf),
        (0x1db,0x93e6b8,b"perp_to_funding_interest_rate",0x1ec),
        (0x204,0x93e6d5,b"perp_to_funding_clamp",0x218),
    ]:
        load = 0x5b00ae0+offset
        key(FUNDING,load,load+12,addr,value)
        found[FUNDING].append(caller(0x5b00ae0+call,0x50996f0))
    for site in TARGETS[FEE][1]:
        key(FEE,site-22,site-5,0x93e4b2,b"maxFeePerGas")
    require(t.location(0x649fc48)[0].endswith("z_vendor/ruint/src/support/serde.rs")
            and t.location(0x649fc48)[1:]==[48,10],"ruint hex")
    for va,edges in [(IMPACT,[(0x510db12,0x54282a0),(0x510dc02,0x4dfe400)]),
                     (FUNDING,[(0x510d69c,0x54282a0),(0x510d6e2,0x5113ed0)])]:
        for site,dest in edges:
            found[va].append(caller(site,dest))
    key(EVENTS,0x51ce505,0x51ce511,0x91fcba,b"events")
    for off,addr,label in [(0x3e,0x91fc2f,b"update_class"),(0x68,0x91fc3b,b"mark_px_inputs"),
                           (0x99,0x91fc49,b"spot_px_inputs"),(0xc3,0x91fc57,b"external_perp_px_inputs")]:
        load = 0x51cccc0+off
        key(EVENTS,load,load+12,addr,label)
    found[EVENTS].append(caller(0x51ccdaa,0x520a0a0))
    key(EVENTS,0x520a0a8,0x520a0af,0x91fc6e,b"oracle_pxs")
    return found


def objects(path,t,lengths,candidates,accepted):
    symbols, definitions = {}, {}
    files = sorted((path/"release/deps").glob("*.o"))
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
            if va not in accepted or TARGETS[va][0] not in sym:
                continue
            if any(a!=-4 or k not in (2,4,9) for _,k,a,_ in ops):
                continue
            if compare(code,t.read(va,len(code)),fields(ops))["relocation_qualified"]:
                candidates[va].append((sym,code,ops,obj))
    return symbols,definitions


def check(path):
    t = reader.Target()
    frames = unwind.Image(t.b,unwind.TARGET_NAMES)
    callers = incoming(t)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(row[0],16):row for row in csv.reader(f,delimiter="\t") if row[0].startswith("0x")}
    lengths = {t.fde[a]-a:a for a in TARGETS if a!=FUNDING}
    require(len(lengths)==len(TARGETS)-1,"ambiguous size")
    candidates = {a:[] for a in TARGETS}
    compact_symbols, compact_defs = objects(path/"compact",t,lengths,candidates,{EVENTS})
    symbols,definitions = objects(path/"pretty",t,lengths,candidates,{IMPACT,FEE})
    # Both sequence symbols have identical bytes. Distinguish the source
    # objects by following the actual compiler edges to the scalar writers.
    choices = candidates[IMPACT]
    require(len(choices)==2,"two pair types")
    for va,lens in [(IMPACT,[382,382]),(FUNDING,[382,593])]:
        candidates[va] = []
        for choice in choices:
            _,_,ops,_ = choice
            (body,rs), = symbols[ops[0][3]]
            scalars = [symbols[s][0] for _,k,_,s in rs if k==4 and "serialize_element" in s]
            if [len(b) for b,_ in scalars]==lens:
                candidates[va].append(choice)
                if va==FUNDING:
                    b,rs = scalars[-1]
                    require(t.fde[0x5113ed0]-0x5113ed0==len(b) and
                            compare(b,t.read(0x5113ed0,len(b)),fields(rs))["relocation_qualified"],"float")
    bodies,records,offsets = b"",[],{}
    pretty_symbols,pretty_defs = symbols,definitions
    for va,(role,sites,dests) in TARGETS.items():
        symbols,definitions = ((compact_symbols,compact_defs) if va==EVENTS else (pretty_symbols,pretty_defs))
        require(len(candidates[va])==1,"no probe "+hex(va))
        (sym,code,ops,obj), = candidates[va]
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
                opcode = b"\xe8"
                require(k==4 and target[q-len(opcode):q]==opcode and dest in t.fde,"direct")
                item.update(opcode=opcode.hex())
                raw = t.read(dest,t.fde[dest]-dest)
                children = symbols.get(s,[])
                item.update(symbol=s.split(".llvm.")[0],target_length=len(raw),target_sha256=sha(raw),
                            source_lengths=sorted({len(b) for b,_ in children}))
                equal = [(b,rs) for b,rs in children if len(b)==len(raw) and
                         all(kk in (2,4,9) for _,kk,_,_ in rs)]
                if len(equal)==1:
                    b,rs = equal[0]
                    item.update(source_hex=b.hex(),relocations=fields(rs),comparison=compare(b,raw,fields(rs)))
                if dest in (0x4f00530,0x51cccc0,0x50a3510,RESERVE):
                    require(item["comparison"]["relocation_qualified"],"helper")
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
    if len({r["start"] for r in records}) != len(records): raise ValueError("duplicate start")
    ev,src = REL+"/census.json",REL+"/bodies.bin"
    windows = []
    labels = {EVENTS:"serialize_entry for events",IMPACT:"collect_seq for override_impact_usd",FUNDING:"collect_seq for three funding maps",
              FEE:"serialize_entry for maxFeePerGas"}
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        formatter = "CompactFormatter" if va==EVENTS else "PrettyFormatter"
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",
            component="foundation",dependency="vendored-crates",start=va,end=end,
            label=f"serde_core {labels[va]} with {formatter} ({va:#x})",
            source_kind="Rust 1.95.0 ThinLTO, serde_json and ruint probe with inlining hints",
            boundary_basis="Complete .text FDE, decoded callers and key loads, equal CFA program",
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
        for sub in ("a","b"):
            for mode in ("compact","pretty"):
                build(args.build_root/sub/mode,mode=="compact")
    code, doc = check(args.build_root/"a")
    require((code,doc)==check(args.build_root/"b"),"repeat")
    for name,data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,name)
        print(sha(data),name)
    for r in doc["records"]:
        print(hex(r["start"]),r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])

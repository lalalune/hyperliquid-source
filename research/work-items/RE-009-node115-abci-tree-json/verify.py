"""RE-009 #3923. Compact ABCI tree, whole compiler sections against #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
spec = importlib.util.spec_from_file_location("writer", ITEMS / "RE-009-node115-abci-writer-replacement/verify.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
d, require = writer.d, writer.require
from elf_index import unwind_index

HARNESS = ITEMS / "RE-002-node115-json-l1map-pair-seq/probe"
ROOT, HEIGHT, HASH, FIELD, TREE = 0x28b5780, 0x25a0120, 0x2599420, 0x25b0bb0, 0x2579da0
NUM, ESC, HEX, GROW = 0x25fba40, 0x25bf330, 0x26310e0, 0x231e050
MEM, MSG, LOC, PAN = 0x64df508, 0x5f2167, 0x6433b98, 0x64df730
SIZES = {FIELD:473, TREE:1179, ROOT:323, HEIGHT:492, HASH:430, ESC:552, HEX:260, NUM:322, GROW:142}
SYMS = {FIELD:"15serialize_entry", TREE:"11collect_seq", ROOT:"Hashes$GT$9serialize",
        HEIGHT:"15serialize_entry", HASH:"15serialize_entry", ESC:"27format_escaped_str_contents",
        HEX:"13serialize_raw", NUM:"7decimal", GROW:"21do_reserve_and_handle"}
SLOTS = {MEM:("memcpy", None), PAN:("5panic", 0x1680e60), 0x64e0b08:("6syntax",0x5c54800),
         0x64e13d8:("6ESCAPE",0x946dcc), 0x64e13e0:("10HEX_DIGITS",0x946ecc),
         0x64e4d08:("10to_hex_raw",0x2eabb50), 0x64df498:("12handle_error",0x141e264),
         0x64df848:("panic_const_sub_overflow",0x1681e40), 0x64df520:("panic_const_add_overflow",0x1681da0)}
KEYS = {0x5ff124:b"height", 0x5ff768:b"abci_digest", 0x5ff773:b"exchange_abci_hash",
        MSG:b"internal error: entered unreachable code", 0x5f3cbb:b"0x",
        0x5f1383: b"".join(f"{i:02d}".encode() for i in range(100))}
LOCS = {LOC: (b"serde_json/src/ser.rs",641,42), 0x6433598:(b"itoa/src/lib.rs",224,1)}
EDGES = {
    ROOT:[0x5ff124,HEIGHT,0x5ff768,HASH,0x5ff773,FIELD,0x64e0b08,GROW,GROW],
    FIELD:[ESC,TREE,HEX,MSG,LOC,PAN]+[GROW]*4,
    HEIGHT:[ESC,NUM,MEM,MSG,LOC,PAN]+[GROW]*5,
    HASH:[ESC,HEX,MSG,LOC,PAN]+[GROW]*4,
    TREE:[NUM,MEM,TREE,HEX]*2+[GROW]*12,
    ESC:[0x64e13d8,0x64e13e0,MEM,0x64e13e0,GROW,GROW,0x64e13e0,GROW,MEM,GROW],
    HEX:[0x64e4d08,ESC,0x5f3cbb,ESC,GROW,GROW,GROW],
    NUM:[0x5f1383]*3+[0x6433598,0x64df848,0x6433598,0x64df520],
    GROW:[0x64df498,0x231dc90,0x64df498],
}
FLAGS = ["--edition=2024","-O","-Csave-temps","-Coverflow-checks=yes"]
MODES = [["-Clto=thin","-Ccodegen-units=16"],
         ["--crate-type=rlib","--cfg=stock","-Crelocation-model=pie",
          "-Cllvm-args=-inlinehint-threshold=300","-Ccodegen-units=1"]]


def deps():
    out = Path("work/pair17").resolve()
    subprocess.run(["cargo","+1.95.0","build","--release","--locked","--offline","-j4",
                    "--manifest-path",HARNESS/"Cargo.toml","--target-dir",out],check=True)
    dep = out/"release/deps"
    args = ["-Ldependency="+str(dep)]
    for name in ("serde","serde_json","impl_serde","itoa"):
        lib, = dep.glob(f"lib{name}-*.rlib")
        args += ["--extern",name+"="+str(lib)]
    return args


def build(args, mode, wrong=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        src = (HERE/"layout.rs").read_text()
        if wrong:
            src = src.replace("exchange_abci_hash:", "exchange_abci_hasx:").replace(
                "Hashes, exchange_abci_hash)", "Hashes, exchange_abci_hasx)")
        (path/"layout.rs").write_text(src)
        subprocess.run(["rustc","+1.95.0",*FLAGS,*MODES[mode],*args,"layout.rs"],cwd=tmp,check=True)
        units = [d.Object(p.read_bytes()) for p in sorted(path.glob("layout.layout.*.rcgu.o"))]
        results = {}
        for va in ([NUM] if mode else SIZES):
            token = "Sealed$u20$for$u20$u64$GT$5write" if mode else SYMS[va]
            obj,name,idx,off,size = single([
                (o,n,i,p,l) for o in units for n,i,p,l in o.functions
                if token in n and l == SIZES[va]])
            sec = obj.sections[idx]["name"]
            body = obj.data[sec]
            require(off == 0 and sec.endswith(name) and sec.startswith(".text.") and len(body)==size, "section")
            refs = [dict(offset=p,kind=k,symbol=s,addend=a,width=4) for p,k,s,a in obj.relocations(sec)]
            pc = single([p for p,k,s,a in obj.relocations(".eh_frame") if (k,s,a)==(2,sec,0)])
            eh = obj.data[".eh_frame"]
            frame = eh[pc-8:pc-4+struct.unpack_from("<I",eh,pc-8)[0]]
            data = {}
            for r in refs:
                if r["kind"] != 2:
                    continue
                s = r["symbol"]
                _,i,at,n = single([t for t in obj.symbols if t[0]==s])
                part = obj.sections[i]["name"]
                raw = obj.data[part]
                require(at==0 and n in (0,len(raw)), "literal extent")
                if part.startswith(".data.rel.ro"):
                    p,info,add = struct.unpack("<QQq",obj.data[".rela"+part])
                    k = info & 0xffffffff
                    require((p,k)==(0,1), "Location pointer")
                    _,j,start,_ = obj.symbols[info >> 32]
                    loc = obj.data[obj.sections[j]["name"]]
                    length,line,col = struct.unpack_from("<QII",raw,8)
                    data[s] = [loc[start+add:start+add+length].decode().split("/")[-3:],line,col]
                else:
                    data[s] = raw.hex()
            results[va] = dict(symbol=name,body=body.hex(),relocations=refs,frame=frame.hex(),data=data)
        if not mode:
            libs = [d.Object(p.read_bytes()) for p in path.glob("layout.serde_json-*.rcgu.o")]
            tables = {}
            for r in results[ESC]["relocations"]:
                s = r["symbol"]
                if "6ESCAPE" not in s and "10HEX_DIGITS" not in s:
                    continue
                lib,i,at,n = single([(o,i,at,n) for o in libs for name,i,at,n in o.symbols
                                     if name==s and i!=0])
                raw = lib.data[lib.sections[i]["name"]][at:at+n]
                tables[s] = raw.hex()
            require(len(tables)==2, "tables")
            results[ESC]["tables"] = tables
        return results


def single(items):
    item, = items
    return item


def read(node, va, length):
    pos = node.offset(va)
    return node.blob[pos:pos+length]


def compare(node, va, rec, names, target):
    code = bytes.fromhex(rec["body"])
    placed = bytearray(code)
    for r,dest in zip(rec["relocations"],EDGES[va],strict=True):
        p,k,s = r["offset"],r["kind"],r["symbol"]
        require(r["addend"]==-4 and code[p:p+4]==bytes(4), "operand")
        if dest in SLOTS:
            label,addr = SLOTS[dest]
            require(k==9 and label in s, "GOT symbol")
            if addr is None:
                require(writer.stream.imported(node,dest)==b"memcpy", "GLOB_DAT")
            else:
                require(node.relative()[dest]==addr, "RELATIVE")
                if dest in (0x64e13d8,0x64e13e0):
                    n = 256 if dest==0x64e13d8 else 16
                    require(read(node,addr,n).hex()==rec["tables"][s],"escape table")
        elif dest in KEYS:
            key = KEYS[dest]
            require(k==2 and rec["data"][s]==key.hex() and read(node,dest,len(key))==key,"literal")
        elif dest in LOCS:
            suffix,line,col = LOCS[dest]
            path,ln,c = rec["data"][s]
            n,l,y = struct.unpack("<QII",read(node,dest+8,16))
            require(k==2 and (ln,c)==(l,y)==(line,col) and "/".join([path[0].split("-")[0], *path[1:]])==suffix.decode()
                    and read(node,node.relative()[dest],n).endswith(suffix),"Location")
        elif dest==0x231dc90:
            require(k==4 and "finish_grow" in s,"grow")
        else:
            require(k==4 and s==names[dest], "call binding")
        struct.pack_into("<i",placed,p,dest-va-p-4)
    require(placed==target,"placed")
    return d.compare(code,target,rec["relocations"])


def verify(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 node #115",d.SHA)
    args_lib = deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        binary = Path(tmp)/"record-test"
        subprocess.run(["rustc","+1.95.0","--edition=2024","--test",*args_lib,
                        HERE/"layout.rs","-o",binary],check=True)
        subprocess.run([binary,"--exact","compact_record"],stdout=subprocess.PIPE,check=True)
        print("Synthetic compact_record boundary fixture passed")
    builds = []
    for i,flags in enumerate(MODES):
        print("rustc +1.95.0",*FLAGS,*flags,"layout.rs")
        rows = build(args_lib,i)
        require(rows==build(args_lib,i),"repeat build")
        builds.append(rows)
    rows,stock = builds
    names = {a:r["symbol"] for a,r in rows.items()}
    candidate = rows[NUM]
    target = read(node,NUM,SIZES[NUM])
    negative = d.compare(bytes.fromhex(candidate["body"]),target,candidate["relocations"])
    require(not negative["relocation_qualified"],"unexpected decimal match")
    print("Decimal wrapper",negative["equal_non_relocation_bytes"],"of 294 non-RELA. Checking stock separately.")
    rows[NUM] = stock[NUM]
    _,index = unwind_index(node.blob)
    frames = {r["start"]:r["fde"] for r in index if r["start"] in rows}
    records, census, bodies = [], {}, bytearray()
    for va,rec in rows.items():
        size = SIZES[va]
        require(node.exact_fde(va)==(va,va+size),"FDE extent")
        target = read(node,va,size)
        metric = compare(node,va,rec,names,target)
        require(metric["relocation_qualified"],"unqualified")
        frame = bytes.fromhex(rec["frame"])
        at = frames[va]
        native = read(node,at,len(frame))
        require(struct.unpack_from("<I",native)[0]+4==len(frame) and
                struct.unpack_from("<iI",native,8)==(va-at-8,size) and frame[8:12]==bytes(4)
                and frame[12:]==native[12:] and native[16]==0,"frame "+hex(va))
        rec.update(start=va,end=va+size,file_offset=node.offset(va),fde=at,native_frame=native.hex(),
                   source_offset=len(bodies),source_length=size,comparison=metric,destinations=EDGES[va],
                   source_body_sha256=d.digest(bytes.fromhex(rec["body"])),target_body_sha256=d.digest(target))
        print(hex(va),size,"B",metric["raw_equal_bytes"],"raw",metric["equal_non_relocation_bytes"],
              "outside",len(rec["relocations"]),"RELA, placed equal")
        if va in (FIELD,TREE):
            census[hex(va)] = writer.census(node,rec)
            require([k for k,v in census[hex(va)]["hits"].items() if v==[
                    hex(x) for x in EDGES[va]]]==[hex(va)], "ambiguous sibling")
            bodies.extend(bytes.fromhex(rec["body"]))
        else:
            del rec["source_offset"]
        records.append(rec)
    # The JSON writer and the caller prepare this specific record.
    chain = {}
    for pc,dest in [(0x2d4cb7c,0x25f19b0),(0x25f19fe,ROOT)]:
        raw = read(node,pc,5)
        require(raw[0]==232 and pc+5+struct.unpack_from("<i",raw,1)[0]==dest,"caller")
        chain[hex(pc)] = raw.hex()
    wrong = build(args_lib,0,True)[ROOT]
    require(wrong["body"]==rows[ROOT]["body"],"renamed field changed instructions")
    tests = 0
    for va,rec in rows.items():
        for p in [0]+[r["offset"] for r in rec["relocations"]]+([None] if va==ROOT else []):
            bad = bytearray(read(node,va,SIZES[va]))
            if p is not None:
                bad[p] ^= 1
            try:
                compare(node,va,wrong if p is None else rec,names,bad)
            except ValueError as exc:
                require(str(exc)==("literal" if p is None else "placed"),"mutation error "+str(exc))
                tests += 1
            else:
                raise ValueError("accepted mutation")
    print(tests,"rejections including changed key with identical instructions")
    print("Two builds per mode, matching CFI payloads. Total",sum(SIZES.values()),"bytes.",
          len(bodies),"bytes selected for registration.")
    data = dict(target_sha256=d.SHA,records=records,census=census,callers=chain,
                slots=SLOTS,locations={hex(a):[s.decode(),l,c] for a,(s,l,c) in LOCS.items()},
                decimal_wrapper=candidate,decimal_mismatch=negative,changed_key=wrong["data"],
                source=d.digest((HERE/"layout.rs").read_bytes()),lock=d.digest((HARNESS/"Cargo.lock").read_bytes()))
    for name,blob in [("compiled.json",(json.dumps(data,indent=2, sort_keys=True)+"\n").encode()),("bodies.bin",bodies)]:
        path = HERE/name
        if args.write:
            path.write_bytes(blob)
        require(path.read_bytes()==blob,"record drift "+name)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target",type=Path,default=d.NODE)
    parser.add_argument("--write",action="store_true")
    verify(parser.parse_args())

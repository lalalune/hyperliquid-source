"""Check one exact unlinked Error::description function against node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = "src/node115-db/vendor/rocksdb-0.21.0"
OLD = "RE-002-node115-zforks-thinlto-byte-matches"
TABLE = 0x6408ad0
ENTRY = 0x1695e80
ROLE = "rocksdb..Error$u20$as$u20$core..error..Error$GT$11description"


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def source(root):
    vendor = root/VENDOR
    pinned(vendor/"LICENSE", "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")
    text = pinned(vendor/"src/lib.rs",
                  "07d9cfe88d05a1df9f61b64820b0caa0da18baf08b78b5d61e617a4b001271f6").decode()
    layout = text[text.index("#[derive(Debug, Clone, PartialEq, Eq)]\npub struct Error"):text.index("impl Error {")]
    methods = text[text.index("impl error::Error for Error"):text.index("#[cfg(test)]\nmod test")]
    return ("// Error and its methods from rust-rocksdb 0.21.0, Apache-2.0\n"
            "use std::{error,fmt};\n"+layout+methods+(HERE/"probe.rs").read_text(encoding="utf-8")).encode()


def build(root, out):
    out.mkdir(parents=True, exist_ok=True)
    (out/"main.rs").write_bytes(source(root))
    rust = ["rustc","+1.95.0","--edition","2021","--crate-name","rocksdb","main.rs"]
    subprocess.run(rust+["--test","-o","tests"], cwd=out, check=True)
    subprocess.run(["./tests"], cwd=out, check=True)
    subprocess.run(rust+["--crate-type","bin","-Csave-temps","-Clinker=true","-Clto=thin",
                         "-Copt-level=3","-Coverflow-checks=yes","-Ccodegen-units=16"], cwd=out, check=True)
    return out

def generate(base, directory):
    root = base.parents[1]
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents

    image = pinned(root/"artifacts/node/115/hl-node", TARGET)
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(name, v, n):
        s = parts[name]
        i = v - s["address"]
        require(0 <= i <= s["size"]-n, name)
        at = s["offset"]+i
        return image[at:at+n]

    def rip(raw, start, offset):
        return start+offset+4+struct.unpack_from("<i",raw,offset)[0]

    def relative(v, length):
        s = parts[".rela.dyn"]
        entries = list(struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"])))
        relevant = [(p-v,k,a) for p,k,a in entries if v <= p < v+length]
        require(len({p for p,k,a in relevant}) == len(relevant) and
                all(k == 8 for p,k,a in relevant), "relative relocation")
        return {p:a for p,k,a in relevant}

    # Find the emitted trait table through the borrow operation, without
    # searching the compiler object for a target byte signature.
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    hits = []
    for path in sorted(directory.glob("rocksdb.rocksdb*rcgu.o")):
        obj = parser["Object"](path.read_bytes())
        hits.extend((path,obj,f) for f in obj.syms if f[1]==2 and f[2] and f[0]=="borrow_detail")
    (path,obj,borrow), = hits
    def func(sec):
        fn, = [s for s in obj.syms if s[1]==2 and s[2]==sec]
        require(fn[3] == 0 and fn[4] == len(obj.section(sec)), "complete function")
        return fn

    def fields(sec):
        return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in sorted(obj.rels(sec))]

    def table(sec,addr,n):
        require(obj.section(sec) == read(".data.rel.ro",addr,n) and
                struct.unpack_from("<QQ",obj.section(sec),8) == (24,8), "table metadata")
        rels = sorted(obj.rels(sec))
        require(all(k == 1 and a == 0 for p,k,a,s in rels), "absolute compiler entries")
        slots = {p:s[2] for p,k,a,s in rels}
        obs = relative(addr,n)
        require(slots.keys()==obs.keys() and len(slots)==len(rels), "table layout")
        return slots,obs

    def witness(fn,addr):
        raw = obj.symbol_bytes(fn)
        require(addr+len(raw) == frames[addr], "witness size "+hex(addr))
        target = read(".text",addr,len(raw))
        rel = fields(fn[2])
        result = compare(raw,target,rel)
        require(result["relocation_qualified"], "witness literal "+hex(addr))
        return dict(start=addr, symbol=fn[0], comparison=result, fields=rel,
                    source_sha256=digest(raw), target_sha256=digest(target))

    borrow_at = 0x1696010
    access = witness(borrow,borrow_at)
    (offset,kind,addend,link), = obj.rels(borrow[2])
    require((offset,kind,addend) == (7,2,-4) and
            rip(read(".text",borrow_at,12),borrow_at,offset)==TABLE, "borrowed table")
    slots,obs = table(link[2],TABLE,88)
    require(obs == {0:0x1695ce0,24:0x1695dc0,32:0x5c41450,40:0x6408ab0,
                    48:0x1695d70,56:0x1695db0,64:ENTRY,72:0x1698e20,80:0x1695d80}, "slots")
    disp,other = table(slots[40],obs[40],32)
    require(disp == {0:slots[0],24:slots[32]} and other == {0:obs[0],24:obs[32]}, "Display table")
    require("rocksdb..Error" in func(slots[0])[0] and
            "Display" in func(slots[32])[0], "compiler roles")
    witnesses = [access]
    for p in (24,48,56,72,80):
        witnesses.append(witness(func(slots[p]),obs[p]))

    # The two static strings distinguish the derived formatter from a
    # different type's same-code Debug body already present in the registry.
    debug = func(slots[24])
    require("rocksdb..Error" in debug[0] and "Debug" in debug[0], "Debug role")
    prev = json.loads(pinned(base/OLD/"records.json",
                      "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c"))
    old = pinned(base/OLD/"bodies.bin",
                 "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7")
    require("h2..proto..streams..buffer..Deque" in prev["records"][72]["symbol"]
            and old[33074:33074+177] == obj.symbol_bytes(debug), "same-code witness")
    literals = []
    for pos,word in ((23,b"Error"),(52,b"message")):
        value, = [s for p,k,a,s in obj.rels(slots[24]) if (p,k,a)==(pos,2,-4)]
        at = rip(read(".text",obs[24],177),obs[24],pos)
        require(obj.section(value[2]) == read(".rodata",at,len(word)) == word, "Debug literal")
        literals.append(dict(offset=pos,address=at,value=word.decode()))

    # Retain the negative TypeId evidence. The separately built crate
    # has a different identity despite the same instruction sequence.
    (p,k,a,tid), = obj.rels(slots[56])
    require((p,k,a)==(6,2,-4) and "type_id" in func(slots[56])[0], "type ID")
    original = read(".rodata",rip(read(".text",obs[56],14),obs[56],6),16)
    rebuilt = obj.section(tid[2])
    require(len(rebuilt)==16 and original != rebuilt, "different type IDs")

    fn = func(slots[64])
    body = obj.symbol_bytes(fn)
    require(ROLE in fn[0] and len(body)==9 and not fields(slots[64]), "description slot")
    target = read(".text",ENTRY,9)
    result = compare(body,target,[])
    require(result["raw_equal"] and frames[ENTRY]==ENTRY+9, "raw exact")
    exact = [v for v,u in frames.items() if u-v==9 and read(".text",v,9)==body]
    require(exact==[ENTRY], "unique complete FDE")
    for j in range(len(body)):
        bad = bytearray(body)
        bad[j] ^= 1
        require(not compare(bytes(bad),target,[])["raw_equal"], "corrupt compiler byte")
    require(all(read(".text",ENTRY+j,9)!=body for j in (-1,1)), "shifted starts")
    require(all(ROLE not in func(s)[0] for p,s in slots.items() if p not in (40,64)),
            "other slots")
    require(read(".data.rel.ro",0x6408b48,88)!=obj.section(link[2]), "other table")
    record = dict(start=ENTRY,end=ENTRY+9,target_body_sha256=digest(target),source_body_sha256=digest(body),
                  source_symbol=fn[0],source_offset=0,relocations=[],comparison=result)
    report = dict(target_sha256=TARGET,probe_sha256=digest(source(root)),table=TABLE,slots=obs,display=other,
                  type_ids=dict(target=original.hex(),probe=rebuilt.hex()),debug_literals=literals,
                  witnesses=witnesses,records=[record])
    print("node #115",TARGET)
    print(path.name, digest(path.read_bytes()))
    print("description",hex(ENTRY),len(body),"raw exact, 0 fields, 9 bit flips, 2 shifts")
    print("Uncredited witnesses",[(hex(w["start"]),w["comparison"]["raw_equal_bytes"]) for w in witnesses])
    return {"bodies.bin":body,"comparison.json":(json.dumps(report,separators=(",",":"))+"\n").encode()}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    pick = cli.add_mutually_exclusive_group(required=True)
    pick.add_argument("--objects",type=Path)
    pick.add_argument("--build-dir",type=Path)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects or build(base.parents[1],args.build_dir.resolve())
    for name,raw in generate(base,objects).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()

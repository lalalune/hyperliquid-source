"""Rebuild the #115 fixed array visitor and its two-slot group specialization."""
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
from measure import Target, compare, imports, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, GROUP, DROP, RESUME = 0x3716040, 0x41ae280, 0x41c70d0, 0x63f0a50
TABLES = {
    0x6469120: (2048, 1, VA, 0x3715ff0),
    0x647ad28: (1, 1, 0x1419620, 0x14193f0),
    0x6488138: (8, 8, 0x14199b0, 0x14196d0),
}
VECTORS = [0x451f30, 0x451d10, 0x455ab0, 0x450290, 0x455eb0, 0x451700, 0x451030, 0x4509e0, 0x455700]
GOT = {0x64df750: "memset", 0x64df508: "memcpy"}
DESTS = {VA: [0x64df750, *VECTORS, 0x647ad28, 0x64df508, 0x6488138, GROUP],
         GROUP: [DROP, DROP, RESUME]}
FLAGS = ["--edition=2024", "--emit=obj", "-O", "-Coverflow-checks=true", "-Ccodegen-units=3",
         "-Clto=thin", "-Cllvm-args=-threads=2", "--crate-name=fixed"]
GROUPS = BASE / "RE-002-node115-elf-root-groups/groups.rs"


def build(source):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder/"fixed.rs").write_text(source.replace("../RE-002-node115-elf-root-groups/groups.rs", str(GROUPS)))
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "fixed.rs"], cwd=tmp, check=True)
        functions = {}
        for path in sorted(folder.glob("fixed.fixed.*.rcgu.o")):
            obj = uw.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                for name in names:
                    functions[name] = obj, sec, pos, size
        def extract(name):
            elf, sec, pos, size = functions[name]
            body = elf.body(sec, pos, size)[0]
            fields = [(k-pos, kind, sym, add) for k,(kind,sym,add) in sorted(elf.relocations(sec).items())
                      if pos <= k < pos+size]
            return body, fields, elf.frame(sec,pos), elf
        first = extract("bytes")
        symbol, = [first[3].symbol(sym) for _,kind,sym,_ in first[1] if kind == 4]
        require("5group17" in symbol, symbol)
        return {VA: first, GROUP: extract(symbol)}


def tables(t):
    parent = 0x3714d60
    code = t.body(parent)
    require(len(code) == 140 and t.relative[0x646ecc8] == parent and
            t.read(0x646ecb8, 16) == struct.pack("<QQ", 2064, 8), "parent layout")
    require({i.address:dest for i,dest in refs(t,parent,code).values()} ==
            {0x3714d73:0x64652c8, 0x3714d95:0x6469120, 0x3714de2:0x41adc70}, "parent references")
    insns = {i.address:i.mnemonic+" "+i.op_str for i in t.disassemble(parent,code)}
    require(insns[0x3714d67] == "lea rcx, [rdi + 0x800]" and
            insns[0x3714d7f] == "lea rdx, [rdi + 0x808]" and
            insns[0x3714d90] == "mov qword ptr [rsp + 0x28], rdi", "parent order")
    observed = {}
    for va, (size, align, visit, ctor) in TABLES.items():
        require(t.read(va,24) == struct.pack("<QQQ",0,size,align), "descriptor header")
        require({k-va:v for k,v in t.relative.items() if va <= k < va+40} == {24:visit,32:ctor}, "slots")
        observed[hex(va)] = dict(size=size, align=align, methods=[
            dict(va=hex(fn), size=len(t.body(fn)), sha256=sha(t.body(fn))) for fn in (visit,ctor)])
    require([a for a,b in t.relative.items() if b == VA] == [0x6469138], "parent table")
    def section(name):
        s, = [s for s in t.sections if s["name"] == name]
        return t.read(s["address"],s["size"])
    dynsym, names = section(".dynsym"), section(".dynstr")
    found = {}
    for slot, info, add in struct.iter_unpack("<QQq",section(".rela.dyn")):
        if slot in GOT:
            require(info & 0xffffffff == 6 and not add, "GLOB_DAT")
            off, = struct.unpack_from("<I",dynsym,24*(info>>32))
            found[slot] = names[off:].split(b"\0",1)[0].decode()
    require(found == GOT and imports(t)[RESUME] == "_Unwind_Resume", "imports")
    return observed


def local(elf, sym, dest, t):
    _, _, sec, pos, _ = elf.syms[sym]
    if dest in VECTORS:
        value = elf.section(sec)[pos:pos+16]
        require(len(value) == 16 and value == t.read(dest,16), "SIMD constant")
        return list(struct.unpack("<QQ",value))
    size, _, _, _ = TABLES[dest]
    header = elf.section(sec)[pos:pos+40]
    require(len(header)==40 and header[:24] == t.read(dest,24) and not any(header[24:]), "object header")
    slots = {k-pos:r for k,r in elf.relocations(sec).items() if pos <= k < pos+40}
    require(set(slots)=={24,32}, "object vtable")
    symbols = []
    for k,role in [(24,"5visit"),(32,"8children")]:
        kind, index, add = slots[k]
        name = elf.symbol(index)
        require(kind == 1 and not add and f"u{size*8}$GT$"+role in name, name)
        symbols.append(name)
    return symbols


def measure(t, built):
    image = uw.Image(t.data)
    data = dict(target_sha256=SHA, tables=tables(t), records=[], models=[],
                inputs={p.name:sha(p.read_bytes()) for p in (GROUPS,HERE/"fixed.rs")})
    raw = bytearray()
    for va, (body, fields, frame, elf) in built.items():
        native = t.body(va)
        rel = [dict(offset=k, width=4, kind=kind, addend=add) for k,kind,_,add in fields]
        result = compare(body,native,rel)
        require(result["relocation_qualified"], result)
        edges = refs(t,va,native)
        require(set(edges) == {r["offset"] for r in rel}, "operands")
        placed = bytearray(body)
        bindings = []
        for (k,kind,sym,add), dest in zip(fields,DESTS[va],strict=True):
            name = elf.symbol(sym)
            require(edges[k][1] == dest and add == -4 and body[k:k+4] == bytes(4), name)
            record = dict(symbol=name, dest=hex(dest), offset=k)
            if dest in GOT:
                require(kind==9 and name==GOT[dest], name)
            elif dest in VECTORS or dest in TABLES:
                require(kind==2, name)
                record["data"] = local(elf,sym,dest,t)
            else:
                token = {GROUP:"5group17", DROP:"drop_in_place$LT$core..option..Option$LT$fixed..model..Node",
                         RESUME:"_Unwind_Resume"}[dest]
                require(kind==4 and token in name, name)
            bindings.append(record)
            struct.pack_into("<i",placed,k,dest-va-k+add)
            bad = bytearray(native)
            bad[k] ^= 1
            require(compare(body,bad,rel)["relocation_qualified"] and refs(t,va,bad)[k][1]!=dest, "wrong dest")
        require(placed==native, "placement")
        require(not compare(bytes([body[0]^1])+body[1:],native,rel)["relocation_qualified"], "opcode")
        target = image.frame(va)
        gaps = uw.differences(frame,target)
        end = uw.program_end(frame["cfa"])
        require(end == uw.program_end(target["cfa"]) and frame["cfa"][:end]==target["cfa"][:end], "CFI")
        require(set(gaps)<={"cfa","personality"} and frame["lsda"]==target["lsda"],gaps)
        require("range" in uw.differences(dict(frame,range=len(body)-1),target), "extent")
        peers = [v for v,f in t.fdes.items() if f["end"]-v==len(body)]
        hits = [v for v in peers if compare(body,t.body(v),rel)["relocation_qualified"]]
        require(va in hits and (va!=VA or hits==[va]), hits)
        print(hex(va),"length",len(body),"raw",result["raw_equal_bytes"],"outside",result["non_relocation_bytes"],
              "placed",len(placed),"fields",len(fields),"unwind",gaps,"peers",len(peers),"hits",list(map(hex,hits)))
        data["records"].append(dict(start=va,end=va+len(native),fde=hex(t.fdes[va]["fde"]),
                                    target_body_sha256=sha(native),source_body_sha256=sha(body),comparison=result,
                                    unwind=target,bindings=bindings,equal_length=len(peers),matches=list(map(hex,hits))))
        data["models"].append(dict(offset=len(raw),length=len(body),relocations=rel,unwind=frame))
        raw.extend(body)
    return raw, json.dumps(data,indent=2,default=bytes.hex, sort_keys=True).encode()+b"\n"


def run(write):
    t = Target()
    require(sha(t.data)==SHA, "target")
    print("node #115", SHA, *FLAGS)
    src = (HERE/"fixed.rs").read_text()
    first, second = [measure(t,build(src)) for _ in range(2)]
    require(first==second, "build drift")
    for length in [2047,2049]:
        body = build(src.replace("[u8; 2048]",f"[u8; {length}]"))[VA][0]
        require(body!=first[0][:567], "length control")
        print("width",length,"bytes",len(body),sha(body))
    for name,content in zip(["bodies.bin","census.json"], first):
        p = HERE/name
        if write:
            p.write_bytes(content)
        require(p.read_bytes()==content if name=="bodies.bin" else
                stable_symbols(p.read_bytes())==stable_symbols(content), name)
    print("PASS: two builds, descriptor and operand bindings, placement, unwind, size and mutation controls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    run(parser.parse_args().write)

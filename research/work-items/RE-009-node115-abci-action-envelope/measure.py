"""Static #115 action envelope comparison at the observer boundary."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
from dispatch import ROOT, Target, compare, imports, location, operands, require, sha
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-wrapped-action-caller/harness"
OUT = ROOT / "work/envelope31"
VA, CHILD, RESERVE, GROW = 0x38d91b0, 0x36c5720, 0x43bd910, 0x43bd550
RESET, PUSH, FREE, COPY, RESUME = 0x64df498, 0x64df688, 0x64df4a0, 0x64df508, 0x63f0a50
LINKS = {
    VA: [CHILD, 0x64df598, RESERVE] + [PUSH]*5 + [COPY, FREE] + [RESERVE]*3
        + [RESET, FREE, FREE, RESUME, FREE, RESUME],
    RESERVE: [RESET, GROW, RESET],
    GROW: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
}
GOT = {
    RESET: (0x141e264, "handle_error"), PUSH: (0x141e080, "grow_one"),
    FREE: (0x635de30, "_rjem_sdallocx"), 0x64df598: (0x6355900, "_rjem_calloc"),
    0x64df580: (0x635a790, "_rjem_rallocx"), 0x64df588: (0x635a7a0, "_rjem_realloc"),
    0x64df590: (0x63577f0, "_rjem_mallocx"), 0x64df480: (0x6355830, "_rjem_malloc"),
}
CALLERS = {0x22ec9b0: 0x22ecfcd, 0x38d8980: 0x38d8a3f, 0x54848e0: 0x5484f79,
           0x54851a0: 0x5485839}


def build(source):
    deps = OUT / "release/deps"
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        (folder / "main.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--emit=obj",
                        "-O", "-Coverflow-checks=yes", "-Ccodegen-units=3", "-Clto=thin",
                        "-Cllvm-args=-threads=2", "--crate-name=probe", "-L", f"dependency={deps}",
                        "--extern", f"tikv_jemallocator={jem}", "main.rs"], cwd=tmp, check=True)

        objects = [uw.Object(p.read_bytes()) for p in folder.glob("probe.probe.*.rcgu.o")]

        def take(token):
            (elf, name, sec, pos, length), = [
                (obj, n, section, offset, size) for obj in objects
                for names, section, offset, size in obj.functions() for n in names if token in n
            ]
            body = elf.body(sec,pos,length)[0]
            fields = [(dict(offset=k-pos,width=4,kind=kind,addend=add),elf.symbol(sym))
                      for k,(kind,sym,add) in sorted(elf.relocations(sec).items()) if pos<=k<pos+length]
            return name, body, fields, elf.frame(sec,pos)

        return [take(token) for token in ["7message17h", "do_reserve_and_handle", "11finish_grow"]]


def refs(t, va, body):
    return operands(t.disassemble(va, body), va, va+len(body))


def check_calls(t):
    require([k for k,v in t.relative.items() if v == VA] == [0x64e4f28], "envelope slot")
    callers = []
    for start, pc in CALLERS.items():
        b = t.body(start)
        sites = [i.address for i, d in refs(t, start, b).values() if d == 0x64e4f28 and i.mnemonic == "call"]
        require(sites == [pc], sites)
        callers.append(dict(start=hex(start), size=len(b), sha256=sha(b), site=hex(pc),
                            call_context=t.read(pc-16, 40).hex()))
    start = 0x22ec9b0
    body = t.body(start)
    targets = {i.address:d for i,d in refs(t, start, body).values()}
    require(targets[0x22ecfa1] == 0x2c69220 and targets[0x22ed179] == 0x642d310
            and location(t,0x642d310) == "state.rs:460:78", "wrapped action and location")
    require(t.read(targets[0x22ed16b],43) == b"called `Result::unwrap()` on an `Err` value", "unwrap")
    code = {i.address:f"{i.mnemonic} {i.op_str}" for i in t.disassemble(start,body)}
    anchors = {0x22ecfaa:"mov r12, qword ptr [r13 + 0x4278]", 0x22ecfb4:"je 0x22ed025",
               0x22ecfb6:"mov rbx, qword ptr [r13 + 0x4280]", 0x22ecfca:"mov rsi, r14",
               0x22ecfd3:"cmp word ptr [rsp + 0xd0], 0x1a2", 0x22ecfdd:"jne 0x22ed0f7",
               0x22ecfe5:"cmp bpl, 0xf", 0x22ecfe9:"sete dl",
               0x22ecffc:"mov rcx, qword ptr [rsp + 0xe8]", 0x22ed00f:"call qword ptr [rbx + 0x20]"}
    require(all(code[k]==v for k,v in anchors.items()), "observer branch")
    return dict(callers=callers, anchors={hex(k):v for k,v in anchors.items()},
                location="state.rs:460:78", envelope_slot="0x64e4f28")


def imports_check(t):
    def section(name):
        row, = [s for s in t.sections if s["name"] == name]
        return t.read(row["address"], row["size"])
    info, = [i for va, i, add in struct.iter_unpack("<QQq", section(".rela.dyn"))
             if va == COPY and not add and i & 0xffffffff == 6]
    off, = struct.unpack_from("<I", section(".dynsym"), 24 * (info >> 32))
    require(section(".dynstr")[off:].split(b"\0", 1)[0] == b"memcpy", "GLOB_DAT")
    require(imports(t)[RESUME] == "_Unwind_Resume", "PLT")
    require(all(t.relative[k] == v for k,(v,_) in GOT.items()), "allocator")


def measure(t, models):
    imports_check(t)
    image = uw.Image(t.data)
    expected = {CHILD:"7payload17h", RESERVE:models[1][0], GROW:models[2][0],
                COPY:"memcpy", RESUME:"_Unwind_Resume", **{k:v for k,(_,v) in GOT.items()}}
    raw = bytearray()
    compiled, records = [], []
    for (va, dests), (name, code, fields, frame) in zip(LINKS.items(), models, strict=True):
        native = t.body(va)
        rows = [r for r,_ in fields]
        cmp = compare(code, native, rows)
        require(cmp["relocation_qualified"], name)
        placed = bytearray(code)
        edges = refs(t, va, native)
        require(set(edges) == {r["offset"] for r in rows}, "external operands")
        for (r, sym), dest in zip(fields, dests, strict=True):
            pos = r["offset"]
            require(r["kind"] == (9 if dest in GOT or dest == COPY else 4)
                    and r["width"] == 4 and r["addend"] == -4, sym)
            require(expected[dest] in sym and edges[pos][1] == dest and code[pos:pos+4] == bytes(4), sym)
            struct.pack_into("<i",placed,pos,dest-va-pos-4)
            bad = bytearray(native)
            bad[pos] ^= 1
            require(compare(code,bad,rows)["relocation_qualified"] and
                    refs(t,va,bad)[pos][1] != dest and placed != bad, "destination mutation")
        require(placed == native, "placement")
        for pos in range(len(placed)):
            placed[pos] ^= 1
            require(placed != native, "byte mutation")
            placed[pos] ^= 1
        require(not compare(bytes([code[0]^1])+code[1:],native,rows)["relocation_qualified"], "opcode")
        target = image.frame(va)
        gaps = uw.differences(frame,target)
        require(uw.program_end(frame["cfa"]) == uw.program_end(target["cfa"]), "CFA extent")
        end = uw.program_end(frame["cfa"])
        require(frame["cfa"][:end] == target["cfa"][:end], "CFI")
        if va == VA:
            require(frame["personality"] == "rust_eh_personality" and target["personality"] == "0x5cad7b0"
                    and len(frame["sites"])==7, "unwind")
        require(set(gaps) <= {"cfa","personality"} and frame["lsda"] == target["lsda"], gaps)
        require("range" in uw.differences(dict(frame,range=len(code)-1),target), "short extent")
        compiled.append(dict(name=name,offset=len(raw),length=len(code),sha256=sha(code),relocations=rows,
                             symbols=[s for _,s in fields], unwind=frame))
        raw.extend(code)
        print(hex(va),len(code),"raw",cmp["raw_equal_bytes"],"qualified",cmp["non_relocation_bytes"],
              "placed",len(placed),"edges",len(edges),"unwind",gaps)
        records.append(dict(start=va,end=va+len(native),target_body_sha256=sha(native),
                            source_body_sha256=sha(code),comparison=cmp,unwind=target,
                            destinations=[hex(v) for v in dests]))
    peers = [v for v,f in t.fdes.items() if f["end"]-v==len(models[0][1])]
    hits = [v for v in peers if compare(models[0][1],t.body(v),compiled[0]["relocations"])["relocation_qualified"]]
    require(hits == [VA], hits)
    print("equal-size FDEs",len(peers),"qualified",list(map(hex,hits)))
    return raw, dict(target_sha256=SHA, models=compiled,records=records,context=check_calls(t),
                     equal_size=list(map(hex,peers)), got={hex(k):hex(v) for k,(v,_) in GOT.items()})
def stable_symbols(data):
    # rustc hashes include source paths. Preserve equality classes and all other text.
    ids = {}
    def number(m):
        return ids.setdefault(m[0], f"@{len(ids)}")
    return re.sub(rb"17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}|\.llvm\.[0-9]+",
                  lambda m: number(m).encode(), data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, SHA)
    print(SHA)
    subprocess.run(["cargo","+1.95.0","build","--locked","--release","--offline","-p","probe",
                    "--manifest-path",HARNESS/"Cargo.toml","--target-dir",OUT,"-j3"],check=True)
    src = (HERE/"probe.rs").read_text()
    models = build(src)
    require(models==build(src), "two object builds differ")
    raw, doc = measure(t, models)
    doc["inputs"] = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in
                     [HERE/"probe.rs",HARNESS/"Cargo.lock",HARNESS/"Cargo.toml",HARNESS/"probe/Cargo.toml"]}
    doc["controls"] = []
    for old,new in [("who.0 == 1","who.0 != 0"), ("nonce.to_be_bytes","nonce.to_le_bytes"),
                    ("3 - i","i"), ("End = 417","End = 416"), ("bytes.extend(user)","bytes.extend_from_slice(&user)")]:
        require(src.count(old)==1,old)
        name,b,fields,_ = build(src.replace(old,new))[0]
        cmp = None
        if len(b)==len(t.body(VA)):
            cmp = compare(b,t.body(VA),[r for r,_ in fields])
            require(not cmp["relocation_qualified"],new)
        doc["controls"].append(dict(change=new, offset=len(raw), length=len(b), sha256=sha(b),
                                    comparison=cmp,relocations=[r for r,_ in fields]))
        raw.extend(b)
        print("rejected",new,len(b),sha(b))
    raw = bytes(raw)
    output = (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()
    for filename, data in [("bodies.bin",raw),("census.json",output)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        saved = path.read_bytes()
        require(data == saved or (filename == "census.json" and
                stable_symbols(saved) == stable_symbols(data)), filename)
        print(filename, sha(saved))

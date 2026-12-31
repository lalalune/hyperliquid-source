"""RE-009 #3923. Compare the archive's same-build filter, collector and projection."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-action-envelope"))
from measure import (ROOT, HARNESS, Target, compare, imports, refs, require, sha,
                     stable_symbols, uw, GOT, RESUME, FREE, COPY, RESET, RESERVE, GROW,
                     LINKS as ENVELOPE)


_exact_require = require


def require(ok, detail):
    """The shared check takes an exact bool and str; several checks here pass a tuple or record as detail."""
    _exact_require(bool(ok), str(detail))

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUT = ROOT / "work/dep77"
OWNER, FILTER, TEST, MAP = 0x38c40f0, 0x3d71420, 0x38dddb0, 0x37c0160
DIGITS, ALLOC, CMP = 0x46ea12, 0x64df480, 0x64dfb50
TABLE = "".join(f"{i:02}" for i in range(100)).encode()
LINKS = {
    MAP: [DIGITS, ALLOC, COPY, RESET, RESUME],
    TEST: [DIGITS, ALLOC, COPY, CMP, FREE, RESET],
    FILTER: [TEST, ALLOC, TEST, RESERVE, RESET, FREE, RESUME],
    RESERVE: ENVELOPE[RESERVE], GROW: ENVELOPE[GROW],
}


def build(src):
    deps = OUT / "release/deps"
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        (folder / "main.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                        "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-threads=3",
                        "--emit=obj,link", "-Csave-temps", "--crate-name=probe",
                        "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                        "main.rs"], cwd=tmp, check=True)
        objects = [uw.Object(p.read_bytes()) for p in folder.glob("probe.probe.*.rcgu.o")]

        def take(token, calls=None):
            hits = []
            for o in objects:
                for names, sec, pos, length in o.functions():
                    for name in names:
                        if token not in name:
                            continue
                        fields = [(dict(offset=k-pos, width=4, kind=kind, addend=add), o.symbol(sym))
                                  for k, (kind, sym, add) in sorted(o.relocations(sec).items())
                                  if pos <= k < pos+length]
                        if calls is None or any(s == calls for _, s in fields):
                            hits.append((name, o.body(sec, pos, length)[0], fields, o.frame(sec, pos)))
            require(len(hits) == 1, (token, len(hits)))
            return hits[0]

        project = take("4fold17h")
        test = take("8call_mut17h")
        collector = take("9from_iter17h", test[0])
        symbol = project[2][0][1]
        require(symbol == test[2][0][1] and symbol.startswith("anon."), "shared decimal table")
        core, = folder.glob("probe.core-*.rcgu.o")
        obj = uw.Object(core.read_bytes())
        data, = [obj.section(sec)[start:start+length] for name, kind, sec, start, length in obj.syms
                 if kind == 1 and obj.text(name) == symbol and length == 200]
        require(data == TABLE, "compiled decimal pairs")
        return [project, test, collector, take("do_reserve_and_handle"), take("11finish_grow")]


def context(t):
    def section(name):
        row, = [s for s in t.sections if s["name"] == name]
        return t.read(row["address"], row["size"])
    for slot, symbol in [(COPY,"memcpy"), (CMP,"memcmp")]:
        info, = [i for addr,i,add in struct.iter_unpack("<QQq", section(".rela.dyn"))
                 if addr == slot and not add and i & 0xffffffff == 6]
        off, = struct.unpack_from("<I", section(".dynsym"), 24*(info >> 32))
        require(section(".dynstr")[off:].split(b"\0",1)[0] == symbol.encode(), symbol)
    require(imports(t)[RESUME] == "_Unwind_Resume", "resume PLT")
    require(t.read(DIGITS,200) == TABLE, "node decimal pairs")
    owner = t.body(OWNER)
    calls = {i.address:dst for i,dst in refs(t,OWNER,owner).values() if i.mnemonic == "call"}
    require(calls[0x38c4361] == FILTER and calls[0x38c4819] == MAP, "archive calls")
    insns = {i.address:i.mnemonic+" "+i.op_str for i in t.disassemble(OWNER,owner)}
    anchors = {0x38c432a:"shl rax, 5", 0x38c4351:"lea rdi, [rsp + 0x138]",
               0x38c436e:"mov rax, qword ptr [rsp + 0x148]", 0x38c478a:"mov rbx, qword ptr [rsp + 0x148]",
               0x38c47b7:"mov r14, qword ptr [rsp + 0x140]", 0x38c47e5:"lea rsi, [r14 + rbx*8]",
               0x38c4813:"mov rdx, rsp", 0x38c4816:"mov rdi, r14"}
    require(all(insns[k] == v for k,v in anchors.items()), "handoff")
    return dict(owner=hex(OWNER), length=len(owner), sha256=sha(owner),
                calls={hex(pc):t.read(pc,5).hex() for pc in (0x38c4361,0x38c4819)},
                anchors={hex(k):v for k,v in anchors.items()}, digits=TABLE.decode())


def measure(t, models):
    image = uw.Image(t.data)
    expected = {DIGITS:models[0][2][0][1], TEST:models[1][0], RESERVE:models[3][0],
                GROW:models[4][0], COPY:"memcpy", CMP:"memcmp", RESUME:"_Unwind_Resume"}
    records, sources, raw = [], [], bytearray()
    for (va, dests), (name, code, fields, frame) in zip(LINKS.items(), models, strict=True):
        native = t.body(va)
        rows = [r for r,_ in fields]
        require(len(code) == len(native), (name,len(code),len(native)))
        result = compare(code, native, rows)
        require(result["relocation_qualified"], (name, result))
        edges = refs(t, va, native)
        require(set(edges) == {r["offset"] for r in rows}, "external operands")
        placed = bytearray(code)
        bindings = []
        for (r,symbol), dst in zip(fields, dests, strict=True):
            pos = r["offset"]
            kind = 2 if dst == DIGITS else 9 if dst in GOT or dst in (CMP,COPY) else 4
            require((r["kind"],r["addend"]) == (kind,-4) and code[pos:pos+4] == bytes(4), r)
            require(edges[pos][1] == dst, (symbol,hex(dst)))
            entry = dict(symbol=symbol, to=hex(dst), site=hex(edges[pos][0].address))
            if dst in GOT:
                target, token = GOT[dst]
                require(token in symbol and t.relative[dst] == target and target in t.fdes, entry)
                entry["relative"] = hex(target)
            else:
                require(symbol == expected[dst], entry)
            bindings.append(entry)
            struct.pack_into("<i", placed, pos, dst-va-pos-4)
            bad = bytearray(native)
            bad[pos] ^= 1
            require(compare(code,bad,rows)["relocation_qualified"] and
                    refs(t,va,bad)[pos][1] != dst, "masked wrong destination")
        require(placed == native, "placement")
        require(not compare(bytes([code[0]^1])+code[1:],native,rows)["relocation_qualified"], "opcode")
        target = image.frame(va)
        gaps = uw.differences(frame,target)
        require(set(gaps) <= {"cfa","personality"} and frame["lsda"] == target["lsda"], gaps)
        end = uw.program_end(frame["cfa"])
        require(end == uw.program_end(target["cfa"]) and
                frame["cfa"][:end] == target["cfa"][:end], "CFI")
        if "personality" in gaps:
            require((frame["personality"],target["personality"]) ==
                    ("rust_eh_personality","0x5cad7b0"), "personality")
        require("range" in uw.differences(dict(frame,range=len(code)-1),target), "extent")
        peers = [v for v,f in t.fdes.items() if f["end"]-v == len(code)]
        hits = [v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
        if va in (MAP,TEST):
            require(hits == [va], hits)
        print(hex(va),len(code),"raw",result["raw_equal_bytes"],"qualified",
              result["non_relocation_bytes"],"placed",len(placed),"edges",len(edges),
              "peers",len(peers),"hits",list(map(hex,hits)),"unwind",gaps,flush=True)
        sources.append(dict(name=name, offset=len(raw), length=len(code), sha256=sha(code),
                            relocations=rows, unwind=frame))
        raw.extend(code)
        records.append(dict(start=va,end=va+len(native),fde=t.fdes[va]["fde"],
                            target_body_sha256=sha(native),source_body_sha256=sha(code),
                            comparison=result,bindings=bindings,unwind=target,
                            equal_size=len(peers),hits=hits))
    return raw,dict(target_sha256=SHA,models=sources,records=records,context=context(t))


def run(write):
    t = Target()
    require(sha(t.data) == SHA, SHA)
    print(SHA,flush=True)
    subprocess.run(["cargo","+1.95.0","build","--locked","--release","--offline","-p","probe",
                    "--manifest-path",HARNESS/"Cargo.toml","--target-dir",OUT,"-j3"],check=True)
    src = (HERE/"probe.rs").read_text()
    models = build(src)
    require(models == build(src), "two builds disagree")
    raw, doc = measure(t,models)
    doc["inputs"] = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in
                     [HERE/"probe.rs",HARNESS/"Cargo.lock",HARNESS/"Cargo.toml",HARNESS/"probe/Cargo.toml"]}
    # Change the offset of the height in both operations, preserving the 32-byte stride.
    old = "pub descriptor: [u64; 3],\n    pub height: u64,"
    require(src.count(old)==1,"record")
    wrong = build(src.replace(old,"pub height: u64,\n    pub descriptor: [u64; 3],"))
    doc["wrong_offset"] = []
    for va,(_,code,fields,_) in zip((MAP,TEST),wrong[:2],strict=True):
        rows = [r for r,_ in fields]
        native = t.body(va)
        result = compare(code,native,rows) if len(code)==len(native) else None
        require(not result or not result["relocation_qualified"], "height at zero")
        doc["wrong_offset"].append(dict(target=hex(va),offset=len(raw),length=len(code),
                                        sha256=sha(code),relocations=rows,comparison=result))
        raw.extend(code)
        print("rejected height +0",hex(va),len(code),sha(code))
    output = (json.dumps(doc,indent=2,default=bytes.hex, sort_keys=True)+"\n").encode()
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

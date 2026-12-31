"""RE-009 #3923. Owning round-outcome projection in apply_block."""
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
from measure import ROOT, Target, compare, imports, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROBE = BASE / "RE-009-node115-abci-outcome-map-conversions/probe"
ROWS = BASE / "RE-009-node115-abci-outcome-iterator/rows.rs"
INPUTS = [PROBE/"first.rs", BASE/"RE-009-node115-abci-history-heights/probe.rs", ROWS, HERE/"collect.rs",
          ROOT/"src/node115-base/src/l1_map.rs"]
VA, OWNER, CALL = 0x236eaa0, 0x2d23610, 0x2d242de
RELEASE, RESUME, RESERVE = 0x230f410, 0x63f0a50, 0x231e050
HELPERS = {
    0x244c950: "10dying_next", 0x24feb30: "vec_deque..VecDeque",
    0x2303a90: "Vec$LT$collect17..Bundle", 0x2302b90: "u64$C$collect17..Bundle",
    0x2300ff0: "drop_in_place$LT$collect17..Bundle", 0x2308440: "Enumerate$LT$collect17..Rows",
}
GROW = 0x231dc90
SLOTS = {
    0x64df590: ("_rjem_mallocx", 0x63577f0), 0x64df580: ("_rjem_rallocx", 0x635a790),
    0x64df588: ("_rjem_realloc", 0x635a7a0),
    0x64df480: ("_rjem_malloc", 0x6355830), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df498: ("handle_error", 0x141e264), 0x64df830: ("unwrap_failed", 0x1680c10),
    0x64df520: ("panic_const_add_overflow", 0x1681da0), 0x64df4c0: ("panic_in_cleanup", 0x1680cab),
}
FLAGS = ["--edition=2024", "-Awarnings", "-O", "-Clto=thin", "-Coverflow-checks=yes",
         "--emit=obj", "-Ccodegen-units=3", "--crate-name=collect17", "-Cllvm-args=-threads=2"]


def source():
    base, alloc, rows, collect, _ = (p.read_text() for p in INPUTS)
    base = alloc.split("use std::collections")[0] + base.split('include!("alloc.rs");')[1].split("fn main() {")[0]
    base = base.replace("../../../../src", str(ROOT/"src"))
    require(base.count("fn drop(&mut self)") == 1, "item drop")
    return (base.replace("fn drop(&mut self)", "#[inline(always)] fn drop(&mut self)") +
            rows.split("#[inline(never)]\nfn consume")[0] + collect)


def site(obj, index):
    _, _, sec, start, _ = obj.syms[index]
    size, line, col = struct.unpack_from("<QII", obj.section(sec), start+8)
    kind, sym, add = obj.relocations(sec)[start]
    require(kind == 1, "filename pointer")
    _, _, file_sec, pos, _ = obj.syms[sym]
    path = obj.section(file_sec)[pos+add:pos+add+size]
    return [path.decode(), line, col]


def build(src, control=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder/"collect17.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "collect17.rs"], cwd=tmp, check=True)
        funcs = {}
        for file in sorted(folder.glob("collect17.collect17.*.rcgu.o")):
            obj = uw.Object(file.read_bytes())
            for names, sec, pos, size in obj.functions():
                for name in names:
                    funcs.setdefault(name, []).append((obj, sec, pos, size))

        def take(name):
            found = []
            for obj, sec, pos, size in funcs[name]:
                body = obj.body(sec,pos,size)[0]
                rows, symbols, sites = [], [], {}
                for k,(kind,sym,add) in sorted(obj.relocations(sec).items()):
                    if not pos <= k < pos+size:
                        continue
                    require(kind in (2,4,9) and add == -4 and body[k-pos:k-pos+4] == bytes(4), name)
                    rows.append(dict(offset=k-pos,kind=kind,width=4,addend=add))
                    symbols.append(obj.symbol(sym))
                    if kind == 2:
                        sites[obj.symbol(sym)] = site(obj,sym)
                found.append((body,dict(symbol=name,sha256=sha(body),length=size,relocations=rows,
                                        symbols=symbols,locations=sites,unwind=obj.frame(sec,pos))))
            require(all(rec == found[0] for rec in found), name)
            return found[0]

        gather, = [n for n in funcs if "6gather17h" in n]
        name, = take(gather)[1]["symbols"]
        require("spec_from_iter..SpecFromIter" in name, name)
        result = {VA:take(name)}
        if not control:
            for va, token in {**HELPERS, RESERVE:"do_reserve_and_handle"}.items():
                sym, = {s for s in result[VA][1]["symbols"] if token in s}
                result[va] = take(sym)
            grow, = {s for s in result[RESERVE][1]["symbols"] if "finish_grow" in s}
            result[GROW] = take(grow)
        return result


def context(t):
    body = t.body(OWNER)
    insns = {i.address:i.mnemonic+" "+i.op_str for i in t.disassemble(OWNER,body)}
    anchors = {0x2d23621:"mov rbx, rdx", 0x2d23641:"mov rax, qword ptr [rbx + 0x18]",
               0x2d23645:"mov qword ptr [rsp + 0x240], rax", 0x2d2364d:"mov rcx, qword ptr [rax + 0x38]",
               0x2d238e9:"mov rax, qword ptr [rsp + 0x240]", 0x2d238f1:"mov rbp, qword ptr [rax + 8]",
               0x2d24261:"mov esi, 2", 0x2d24266:"mov qword ptr [rsp + 0x2d8], rsi",
               0x2d242b2:"mov qword ptr [rsp + 0x320], 0", 0x2d242be:"lea rax, [rsp + 0x240]",
               0x2d242c6:"mov qword ptr [rsp + 0x328], rax", 0x2d242ce:"lea rdi, [rsp + 0x2c0]",
               0x2d242d6:"lea rsi, [rsp + 0x2d8]", CALL:"call 0x236eaa0"}
    require(all(insns[k] == v for k,v in anchors.items()), "caller")
    require([k for k,v in insns.items() if k < CALL and "[rsp + 0x240]" in v] ==
            [0x2d23645,0x2d238e9,0x2d242be], "captured slot")
    require(imports(t)[RESUME] == "_Unwind_Resume", "resume PLT")
    require(len(t.body(RELEASE)) == 381 and len(t.body(RESERVE)) == 142, "callee sizes")
    return dict(owner=hex(OWNER), length=len(body), sha256=sha(body),
                anchors={hex(k):v for k,v in anchors.items()}, call=t.read(CALL,5).hex(),
                item_release_sha256=sha(t.body(RELEASE)), reserve_sha256=sha(t.body(RESERVE)))


def measure(t, models):
    image = uw.Image(t.data)
    expected = {va:m["symbol"] for va,(_,m) in models.items()}
    expected.update({RELEASE:"release_item", RESUME:"_Unwind_Resume"})
    raw, sources, records = bytearray(), [], []
    for va,(code,m) in models.items():
        sources.append(dict(m, offset=len(raw)))
        raw.extend(code)
        native = t.body(va)
        rows = m["relocations"]
        result = compare(code,native,rows)
        require(result["relocation_qualified"], (hex(va),result["raw_equal_bytes"]))
        edges = refs(t,va,native)
        require(set(edges) == {r["offset"] for r in rows}, "external operands")
        placed = bytearray(code)
        bindings = []
        for r,s in zip(rows,m["symbols"],strict=True):
            off = r["offset"]
            insn,dst = edges[off]
            entry = dict(site=hex(insn.address), to=hex(dst), symbol=s)
            if dst in SLOTS:
                token, target = SLOTS[dst]
                require(r["kind"] == 9 and token in s and t.relative[dst] == target
                        and target in t.fdes, entry)
                entry["relative"] = hex(target)
            elif dst in (0x642ccb8,0x642fba8,0x642fc20):
                size, line, col = struct.unpack("<QII", t.read(dst+8,16))
                path = t.read(t.relative[dst],size).decode()
                require(r["kind"] == 2 and m["locations"][s] == [path,line,col], entry)
                entry["path_pointer"] = hex(t.relative[dst])
            else:
                require(r["kind"] == 4 and s == expected[dst], entry)
            bindings.append(entry)
            struct.pack_into("<i",placed,off,dst-va-off-4)
            bad = bytearray(native)
            bad[off] ^= 1
            require(compare(code,bad,rows)["relocation_qualified"] and
                    refs(t,va,bad)[off][1] != dst, "masked destination")
        require(placed == native, "placement")
        require(not compare(bytes([code[0]^1])+code[1:],native,rows)["relocation_qualified"], "opcode")
        frame, target = m["unwind"], image.frame(va)
        gaps = uw.differences(frame,target)
        require(set(gaps) <= {"cfa","personality"} and frame["lsda"] == target["lsda"] and
                uw.trimmed(frame["cfa"]) == uw.trimmed(target["cfa"]), (hex(va),gaps))
        if "personality" in gaps:
            require((frame["personality"], target["personality"]) ==
                    ("rust_eh_personality","0x5cad7b0"), "personality")
        require("range" in uw.differences(dict(frame,range=len(code)-1),target), "extent")
        record = dict(start=va, end=va+len(native), fde=t.fdes[va]["fde"],
                      target_body_sha256=sha(native), source_body_sha256=sha(code),
                      comparison=result, bindings=bindings, unwind=target, unwind_differences=gaps)
        if va == VA:
            require(len(code) == 2483 and len(edges) == 50, "collector")
            require("lsda" in uw.differences(dict(frame,lsda=None),target), "cleanup control")
            peers = [v for v,f in t.fdes.items() if f["end"]-v == len(code)]
            hits = [v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
            print("same-size FDEs",len(peers),"hits",list(map(hex,hits)),flush=True)
            require(hits == [VA], hits)
            record.update(equal_size=peers,hits=hits)
        records.append(record)
        print(hex(va),len(code),"raw",result["raw_equal_bytes"],"qualified",
              result["non_relocation_bytes"],"placed",len(placed),"edges",len(edges),"unwind",gaps)
    return raw,dict(target_sha256=SHA,models=sources,records=records,context=context(t))


def run(write):
    t = Target()
    require(sha(t.data) == SHA, SHA)
    print(SHA)
    print("rustc +1.95.0",*FLAGS,"collect17.rs")
    src = source()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder/"checks.rs").write_text(src + (HERE/"tests.rs").read_text())
        for level in ["0", "3"]:
            subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Awarnings", "-Coverflow-checks=yes",
                            "--test", "-Copt-level="+level, "checks.rs"], cwd=tmp, check=True)
            subprocess.run(["./checks","--quiet"], cwd=tmp, check=True, stdout=subprocess.PIPE)
            print("ownership and order passed at opt-level",level)
    models = build(src)
    require(models == build(src), "two builds disagree")
    raw, doc = measure(t,models)
    doc["inputs"] = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in INPUTS}
    doc["controls"] = []
    for name,x in [
        ("no capture",src.replace("let _capture", "let _")),
        ("default drop",src.replace("#[inline(always)] fn drop", "fn drop")),
        ("56-byte item",src.replace("[u64; 8]", "[u64; 7]").replace("Item>() == 64","Item>() == 56")),
    ]:
        body,m = build(x,True)[VA]
        result = compare(body,t.body(VA),m["relocations"]) if len(body) == 2483 else None
        require(not result or not result["relocation_qualified"], name)
        doc["controls"].append(dict(m,control=name,offset=len(raw),comparison=result))
        raw.extend(body)
        print("rejected",name,len(body),sha(body))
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

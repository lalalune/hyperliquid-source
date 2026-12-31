"""RE-009 #3923. Live history pop and tree demotion on node 115. Offline."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("drain", HERE.parent / "RE-009-node115-abci-ready-drain/verify.py")
drain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drain)
p, d, require = drain.p, drain.d, drain.require
POP, ENTRY, REMOVE, COLLECT, STEP = 0x2dcfda0, 0x2dbbe70, 0x26e0e60, 0x23451e0, 0x2450bb0
p.EXTENTS.update({POP: 719, ENTRY: 962, REMOVE: 166, COLLECT: 641, STEP: 938})
step = ("10dying_next", 4, STEP)
collect = ("9from_iter", 4, COLLECT)
p.FIELDS[POP] = [("9remove_kv", 4, REMOVE), collect, step, p.RESUME]
p.FIELDS[ENTRY] = [collect, step, ("16binary_search_by", 4, 0x24c7e50), ("9from_iter", 4, 0x23ac100),
                   drain.ret.FREE, step, p.RESUME, p.RESUME]
p.FIELDS[COLLECT] = [drain.error, ("malloc", 9, 0x64df480), step, step, ("do_reserve", 4, 0x231e050),
                     step, p.CLEAN, step, drain.ret.FREE, p.RESUME, p.CLEAN, step, p.RESUME, p.CLEAN]
p.FIELDS[STEP] = p.FIELDS[drain.NEXT]
p.FIELDS[REMOVE] = [("18remove_kv_tracking", 4, 0x1d639c0), drain.ret.FREE, ("anon.", 2, 0x64376d0),
                    drain.unwrap, ("anon.", 2, 0x5cd788), ("anon.", 2, 0x641fb30), ("5panic", 9, 0x64df730)]


def removal(units, obj, name, idx, off, size):
    sec = obj.sections[idx]["name"]
    code = obj.data[sec]
    require(sec == ".text."+name and off == 0 and size == len(code), "remove extent")
    refs = [dict(offset=a, width=4, kind=k, symbol=s, addend=b) for a,k,s,b in obj.relocations(sec)]
    pc, = [a for a,k,s,b in obj.relocations(".eh_frame") if (k,s,b) == (2,sec,0)]
    frame = obj.data[".eh_frame"]
    length, = struct.unpack_from("<I", frame, pc-8)
    data = {}
    for ref in refs:
        if ref["kind"] != 2:
            continue
        sym = ref["symbol"]
        owner, = [o for o in units if any(n == sym and i for n,i,_,_ in o.symbols)]
        section, raw = drain.data(owner, sym)
        if len(raw) == 33:
            data[sym] = raw.decode()
        else:
            data.update(drain.constants(owner, dict(relocations=[ref])))
    return dict(symbol=name, body=code.hex(), relocations=refs, data=data,
                object_fde=frame[pc-8:pc-4+length].hex())


def build(src, deps, control=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"probe.rs").write_text(src)
        lib, = deps.glob("libchrono-*.rlib")
        subprocess.run(["rustc", "+1.95.0", *drain.FLAGS, "-Ldependency="+str(deps),
                        "--extern", "chrono="+str(lib), "probe.rs"], cwd=tmp, check=True)
        units = [d.Object(f.read_bytes()) for f in sorted(Path(tmp).glob("probe.probe.*.o"))]
    funcs = {fn[0]: (o, *fn) for o in units for fn in o.functions}
    name, = [n for n in funcs if "6oldest17" in n]
    records = {POP: p.extract(*funcs[name])}
    if control:
        return records[POP]
    name, = [n for n in funcs if "6l1_map18L1Map" in n and "5entry17" in n]
    records[ENTRY] = p.extract(*funcs[name])
    for va, ref in zip((REMOVE, COLLECT, STEP), records[POP]["relocations"][:3], strict=True):
        func = funcs[ref["symbol"]]
        rec = removal(units, *func) if va == REMOVE else p.extract(*func)
        if va == STEP:
            rec["data"] = drain.constants(func[0], rec)
        records[va] = rec
    for va, rec in records.items():
        for ref, (label, _, dest) in zip(rec["relocations"], p.FIELDS[va], strict=True):
            require(p.stream.fragment(label, ref["symbol"]), f"{label} vs {ref}")
            if dest in records:
                require(ref["symbol"] == records[dest]["symbol"], "joint symbol")
    (obj, name, idx, off, length), = [f for n,f in funcs.items() if "10or_default17" in n]
    sec = obj.sections[idx]["name"]
    require(off == 0 and length == len(obj.data[sec]), "or_default")
    miss = dict(symbol=name, body=obj.data[sec].hex(), fields=list(obj.relocations(sec)))
    return records, miss


def check_removal(node, rec):
    p.stream.START, p.stream.END, p.stream.FIELDS = REMOVE, REMOVE+166, p.FIELDS[REMOVE]
    src = bytes.fromhex(rec["body"])
    target = p.native(node, REMOVE)
    metric = p.stream.compare(src, rec, target)
    address = p.stream.native_frame(node)
    pos = node.offset(address)
    size, = struct.unpack_from("<I", node.blob, pos)
    frame = node.blob[pos:pos+4+size]
    obj = bytes.fromhex(rec["object_fde"])
    require(struct.unpack_from("<iIB", frame, 8) == (REMOVE-address-8, 166, 0)
            and struct.unpack_from("<iIB", obj, 8) == (0, 166, 0)
            and obj[17:].rstrip(b"\0") == frame[17:].rstrip(b"\0"), "remove CFI")
    for ref, (_, _, dest) in zip(rec["relocations"], p.FIELDS[REMOVE], strict=True):
        if dest == 0x5cd788:
            pos = node.offset(dest)
            require(rec["data"][ref["symbol"]].encode() == node.blob[pos:pos+33], "assertion")
        elif ref["kind"] == 2:
            n, line, col = struct.unpack_from("<QII", node.blob, node.offset(dest)+8)
            pos = node.offset(node.relative()[dest])
            require(rec["data"][ref["symbol"]] == [node.blob[pos:pos+n].decode(), line, col], "location")
    print(hex(REMOVE), metric["raw_equal_bytes"], "raw,", metric["non_relocation_bytes"],
          "outside RELA, FDE", hex(address))
    return dict(start=REMOVE, end=REMOVE+166, comparison=metric, destinations=[f[2] for f in p.FIELDS[REMOVE]],
                frame_address=hex(address), frame=frame.hex(), **rec)


def caller(node):
    start = 0x2c71eb0
    ins = d.decode(p.native(node, start), start)
    refs = {}
    for a,b in [(0x2c73518,0x2c736ae), (0x2c736ae,0x2c73725), (0x2c738a0,0x2c73913),
                (0x2c73ae5,0x2c73b96), (0x2c73bd1,0x2c73bf6), (0x2c7477e,0x2c74799)]:
        while a < b:
            i = ins[a]
            refs[hex(a)] = [i.bytes.hex(), i.mnemonic+" "+i.op_str]
            a += i.size
        require(a == b, "instruction extent")
    for pc, dest in [(0x2c738ba, ENTRY), (0x2c738c4, 0x2423900), (0x2c73b4e, POP)]:
        require(refs[hex(pc)][1] == f"call {dest:#x}", "call")
    for pc,dest in [(0x2c7477e,0x465a95), (0x2c74785,0x63fc148), (0x2c73b64,0x6487460), (0x2c73bd3,0x6487460), (0x2c73afa,0x64e0aa0),
                    (0x2c73b6b,0x64e4ea8), (0x2c73bda,0x64e4ea8)]:
        i = ins[pc]
        require(pc+i.size+struct.unpack("<i", i.bytes[-4:])[0] == dest, "rip operand")
    rel = node.relative()
    require((rel[0x64e4ea8],rel[0x64e0aa0]) == (0x4524e40,0x16290d0), "slots")
    n,line,col = struct.unpack_from("<QII", node.blob, node.offset(0x6487460)+8)
    pos = node.offset(rel[0x6487460])
    require((node.blob[pos:pos+n],line,col) == (b"l1/src/qtys/mod.rs",835,1), "quantity")
    pos = node.offset(0x465a95)
    require(node.blob[pos:pos+34] == b"`NaiveDate - TimeDelta` overflowed", "date subtraction")
    n,line,col = struct.unpack_from("<QII", node.blob, node.offset(0x63fc148)+8)
    pos = node.offset(rel[0x63fc148])
    require(node.blob[pos:pos+n].endswith(b"/chrono/src/naive/date/mod.rs")
            and (line,col) == (2061,38), "date location")
    for pc, expected in [(0x2c73518,"movzx eax, byte ptr [r10 + 0xb9a]"),
                         (0x2c7367e,"cmp al, 2"), (0x2c73680,"mov eax, 2"),
                         (0x2c73685,"mov ecx, 0x1e"), (0x2c7368a,"cmove rcx, rax"),
                         (0x2c73696,"mov eax, 3"), (0x2c7369b,"mov ecx, 0x26"),
                         (0x2c736a0,"cmove rcx, rax"), (0x2c73b18,"cmp rax, qword ptr [rsp + 0x180]"),
                         (0x2c73b20,"jae 0x2c73b27"), (0x2c73b46,"dec rbx"),
                         (0x2c73b49,"je 0x2c73b8d"), (0x2c73b53,"test eax, eax"),
                         (0x2c73b5d,"add r13, r12"), (0x2c73b7b,"cmovb r12, rax")]:
        require(refs[hex(pc)][1] == expected, "batch decision")
    return refs


def main(args, root):
    workspace = HERE.parent / "RE-001-i3917-bridge-retain-predicates/probe"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                    "-p", "chrono", "--manifest-path", str(workspace/"Cargo.toml"),
                    "--target-dir", str(root)], check=True)
    deps = root/"release/deps"
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux node #115", d.SHA)
    print("rustc +1.95.0", *drain.FLAGS, "-Ldependency=<deps> --extern chrono=<rlib> probe.rs")
    files = [HERE/"probe.rs", drain.ret.PROBE/"alloc.rs", Path("src/node115-base/src/l1_map.rs").resolve()]
    src = files[0].read_text().replace("../../../src", str(Path("src").resolve()))
    src = src.replace('include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");', files[1].read_text())
    files.extend([workspace/"Cargo.lock", workspace/"Cargo.toml", workspace/"support/Cargo.toml"])
    records, miss = build(src, deps)
    require((records, miss) == build(src, deps), "repeat build")
    lo,hi = node.exact_fde(0x2423900)
    require((len(miss["body"])//2, hi-lo) == (358,216), "or_default mismatch")
    print("or_default 358 vs 216 unmatched")
    plt = drain.ret.writer.bindings(node)["plt_slot"]
    rows = []
    for va in (POP, ENTRY, COLLECT, STEP):
        if va == STEP:
            drain.check_data(node, va, records[va])
        rows.append(p.verify_body(node, va, records[va], 8))
    rows.append(check_removal(node, records[REMOVE]))
    rows[0]["source_offset"] = 0
    census = drain.ret.writer.census(node, rows[0])
    require(list(census["hits"]) == [hex(POP)], "pop census")
    niche, _ = build(src.replace("use chrono::NaiveDate;", "use std::num::NonZeroI32 as NaiveDate;"), deps)
    for va, rec in records.items():
        require(rec["body"] == niche[va]["body"], "key layout")
    print("NonZeroI32 stand-in gives identical object text for all five functions")
    controls = {}
    for before,after in [("len() < 32","len() <= 32"), ("q.pop_front()", "q.pop_back()"),
                         ("NaiveDate, u64","NaiveDate, u32")]:
        rec = build(src.replace(before,after), deps, True)
        code = bytes.fromhex(rec["body"])
        if len(code) == 719:
            rec["comparison"] = d.compare(code, p.native(node, POP), rec["relocations"])
            require(not rec["comparison"]["relocation_qualified"], "control qualified")
        print(after, len(code), "B rejected", rec.get("comparison", {}).get("non_relocation_difference_offsets", [])[:8])
        controls[after] = rec
    sites = caller(node)
    print(len(sites), "caller instructions. Repeat builds agree.")
    result = dict(target_sha256=d.SHA, records=rows, census=census, controls=controls, anchors=sites, or_default_miss=miss,
                  resume_slot=plt, sources={str(f.relative_to(Path.cwd())): d.digest(f.read_bytes()) for f in files})
    for path, raw in [("compiled.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()),
                      ("body.bin", bytes.fromhex(rows[0]["body"]))]:
        if args.write:
            (HERE/path).write_bytes(raw)
        require((HERE/path).read_bytes() == raw, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    with tempfile.TemporaryDirectory(dir="work") as root:
        main(parser.parse_args(), Path(root).resolve())

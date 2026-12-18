"""Direct tree iteration and reserve chain of the #115 recent-height collector."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "research/work-items/RE-009-node115-abci-live-prior"))
from measure import SHA, Target, compare, imports, location, refs, require, sha, stable_symbols, uw

SLOTS = {
    0x64df480: ("_rjem_malloc", 0x6355830), 0x64df590: ("_rjem_mallocx", 0x63577f0),
    0x64df580: ("_rjem_rallocx", 0x635a790), 0x64df588: ("_rjem_realloc", 0x635a7a0),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df498: ("handle_error", 0x141e264),
    0x64df830: ("unwrap_failed", 0x1680c10),
}
LOC = {0x642fbc0: "navigate.rs:534:47", 0x642e318: "navigate.rs:161:36"}
CALLS = [0x23874c0, 0x64df498, 0x64df480, 0x23874c0, 0x231e050,
         0x64df498, 0x64df4a0, 0x63f0a50]
EDGES = {
    0x2376960: CALLS,
    0x2366e20: CALLS,
    0x23874c0: [0x642fbc0, 0x64df830, 0x642e318, 0x64df830],
    0x231e050: [0x64df498, 0x231dc90, 0x64df498],
    0x231dc90: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
}


def local_site(obj, index):
    _, _, sec, start, _ = obj.syms[index]
    length, line, col = struct.unpack_from("<QII", obj.section(sec), start + 8)
    kind, sym, add = obj.relocations(sec)[start]
    require(kind == 1, "expected filename pointer")
    _, _, file_sec, pos, _ = obj.syms[sym]
    name = obj.section(file_sec)[pos+add:pos+add+length].decode()
    return f"{Path(name).name}:{line}:{col}"


def build(digest):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        cmd = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes",
               "-Csave-temps", "-Clto=thin", "--crate-type=cdylib", "--crate-name", "boundary",
               f"-Ccodegen-units={5 if digest else 3}", "-Cllvm-args=-threads=3", "-Cllvm-args=-import-instr-limit=50",
               HERE.relative_to(ROOT) / "probe.rs"]
        if digest:
            cmd.extend(["--cfg","digest"])
        print("+", *cmd, "--out-dir <temp>", flush=True)
        subprocess.run(cmd + ["--out-dir", tmp], check=True)
        funcs = {}
        for file in Path(tmp).glob("boundary.boundary.*.rcgu.o"):
            obj = uw.Object(file.read_bytes())
            for names, sec, pos, n in obj.functions():
                for name in names:
                    require(name not in funcs, name)
                    funcs[name] = obj, sec, pos, n

        def take(name, token):
            require(token in name, name)
            obj, sec, pos, n = funcs[name]
            code = obj.body(sec, pos, n)[0]
            rows, syms = [], []
            for off, (kind, index, add) in sorted(obj.relocations(sec).items()):
                if pos <= off < pos+n:
                    require(off + 4 <= pos+n and add == -4 and kind in (2,4,9), name)
                    rows.append(dict(offset=off-pos, kind=kind, width=4, addend=add))
                    syms.append(local_site(obj, index) if kind == 2 else obj.symbol(index))
            return code, dict(symbol=name, symbols=syms, relocations=rows,
                              length=n, sha256=sha(code), unwind=obj.frame(sec,pos))

        wrapper = take("collect_digests" if digest else "collect_heights", "collect_")
        sym, = wrapper[1]["symbols"]
        collect = take(sym, "spec_from_iter_nested")
        tree = take(collect[1]["symbols"][0], "map..Iter")
        reserve = take(collect[1]["symbols"][4], "do_reserve_and_handle")
        grow = take(reserve[1]["symbols"][1], "finish_grow")
        return [collect, tree, reserve, grow, wrapper]


def measure(t, compiled, digest):
    image = uw.Image(t.data)
    raw, models, records = bytearray(), [], []
    for body, model in compiled:
        models.append(dict(model, offset=len(raw)))
        raw.extend(body)
    indices = {0x2376960:0, 0x2366e20:0, 0x23874c0:1, 0x231e050:2, 0x231dc90:3}
    require(imports(t)[0x63f0a50] == "_Unwind_Resume", "PLT")
    edges = EDGES
    if digest:
        replace = {0x2376960:0x236ff70, 0x2366e20:0x236e750, 0x23874c0:0x238d1b0}
        edges = {replace.get(v,v):[replace.get(a,a) for a in targets] for v,targets in EDGES.items()}
        indices = {replace.get(v,v):k for v,k in indices.items()}
    for va, destinations in edges.items():
        idx = indices[va]
        code, model = compiled[idx]
        rows = model["relocations"]
        native = t.body(va)
        cmp = compare(code, native, rows)
        require(cmp["relocation_qualified"], hex(va))
        expected = {}
        for r, s, dst in zip(rows, model["symbols"], destinations, strict=True):
            if dst in SLOTS:
                token, impl = SLOTS[dst]
                require(r["kind"] == 9 and token in s and t.relative[dst] == impl, s)
            elif dst in LOC:
                require(r["kind"] == 2 and location(t, dst) == s == LOC[dst], s)
            else:
                symbol = "_Unwind_Resume" if dst == 0x63f0a50 else models[indices[dst]]["symbol"]
                require(r["kind"] == 4 and s == symbol, s)
            expected[r["offset"]] = dst
        require(refs(t, va, native) == expected, hex(va))
        for off in expected:
            bad = bytearray(native)
            bad[off] ^= 1
            require(compare(code, bad, rows)["relocation_qualified"] and
                    refs(t, va, bad) != expected, "moved destination")
        require(not compare(code, bytes([native[0]^1])+native[1:], rows)["relocation_qualified"],
                "opcode control")
        src, dst = model["unwind"], image.frame(va)
        gaps = uw.differences(src,dst)
        require(set(gaps) <= {"personality","cfa"} and
                uw.trimmed(src["cfa"]) == uw.trimmed(dst["cfa"]), gaps)
        if idx in (0,1):
            require(src["personality"] == "rust_eh_personality" and
                    dst["personality"] == "0x5cad7b0", "personality")
            sites = ([(0,528,0,0),(528,154,802,0),(682,158,0,0)], [(524,13,552,0),(537,17,0,0)]) if digest else (
                [(0,560,0,0),(560,156,796,0),(716,118,0,0)], [(502,13,530,0),(515,17,0,0)])
            require(dst["sites"] == sites[idx], "cleanup")
            require("lsda" in uw.differences(dict(src,lsda=None),dst), "cleanup control")
        record = dict(model=idx, start=va, end=va+len(native), target_body_sha256=sha(native),
                      source_body_sha256=model["sha256"], comparison=cmp,
                      destinations={hex(k):hex(v) for k,v in expected.items()},
                      unwind=dst, unwind_differences=gaps)
        if idx == 0 and digest:
            prior = 0x2baff80 if va == 0x236ff70 else 0x2bafce0
            require(refs(t,prior,t.body(prior))[0x281] == va, "digest caller")
            base = ROOT / "research/work-items/RE-009-node115-abci-live-prior"
            old = json.loads((base/"census.json").read_bytes())["models"][4]
            start = old["offset"]
            require(code == (base/"bodies.bin").read_bytes()[start:start+old["length"]] and
                    rows == old["relocations"], "collector changed")
            record["caller"] = dict(start=prior, call=prior+0x280)
        elif idx == 0:
            caller = 0x28b2f10 if va == 0x2376960 else 0x28aeac0
            b = t.body(caller)
            site = caller+0x16cd
            ops = {i.address: i.mnemonic+" "+i.op_str for i in t.disassemble(caller,b)}
            require(len(b) == 6121 and refs(t,caller,b)[0x16ce] == va and
                    ops[site-25] == "mov qword ptr [rsp + 0xe8], 0xa" and
                    ops[site-8] == "lea rsi, [rsp + 0xa0]" and
                    ops[site+20] == "shl rsi, 3", "take bound")
            record["caller"] = dict(start=caller, call=site, sha256=sha(b), excerpt=b[0x16b4:0x16e5].hex())
        records.append(record)
        print(hex(va), len(code), "raw", cmp["raw_equal_bytes"], "qualified",
              cmp["non_relocation_bytes"], "edges", len(expected), "unwind", gaps)
    return bytes(raw), dict(target_sha256=SHA, models=models, records=records,
                            got={hex(k):hex(v) for k,(_,v) in SLOTS.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, SHA)
    print(SHA)
    for digest in [False, True]:
        first = build(digest)
        require(first == build(digest), "two object builds differ")
        raw, doc = measure(t, first, digest)
        print("opcode, destination and cleanup controls passed")
        data = (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()
        prefix = "digest-" if digest else ""
        for name, payload in [("bodies.bin",raw), ("census.json",data)]:
            path = HERE / (prefix+name)
            if args.write:
                path.write_bytes(payload)
            saved = path.read_bytes()
            require(payload == saved or (name == "census.json" and
                    stable_symbols(saved) == stable_symbols(payload)), name)
            print(path.name, sha(saved))

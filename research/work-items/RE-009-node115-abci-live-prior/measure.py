"""Static #115 live prior lookup and its four immediate Rust callees."""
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
from dispatch import ROOT, Target, compare, extract, imports, location, operands, require, sha
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOOKUPS = [(0x2760bc0, 0x2baff80, 0x236ff70, 11), (0x27606d0, 0x2bafce0, 0x236e750, 10)]
MEMCMP = 0x64dfb50
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30}
COLLECT = [0x238d1b0, 0x64df498, 0x64df480, 0x238d1b0,
           0x231e050, 0x64df498, 0x64df4a0, 0x63f0a50]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        cmd = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes",
               "-Csave-temps", "-Clto=thin", "--crate-type=cdylib", "--crate-name", "boundary",
               "-Ccodegen-units=8", "-Cllvm-args=-threads=3", "-Cllvm-args=-import-instr-limit=80",
               HERE.relative_to(ROOT) / "probe.rs"]
        print("+", *cmd, "--out-dir <temp>", flush=True)
        subprocess.run(cmd + ["--out-dir", folder], cwd=ROOT, check=True)

        def take(token):
            obj, name, body, fields = extract(folder, token)
            elf = uw.Object(obj.data)
            frame, = [elf.frame(sec, pos) for names, sec, pos, n in elf.functions()
                      if name in names and len(body) == n]
            return name, body, fields, frame

        top = take("6lookup17h")
        children = [take(s) for r, s in top[2] if s != "memcmp"]
        require(len(children) == 4, "direct calls")
        step = take(children[-1][2][0][1])
        return [top, *children, step]


def check_import(t):
    def section(name):
        row, = [s for s in t.sections if s["name"] == name]
        return t.read(row["address"], row["size"])
    info, = [i for va, i, add in struct.iter_unpack("<QQq", section(".rela.dyn"))
             if va == MEMCMP and not add and i & 0xffffffff == 6]
    off, = struct.unpack_from("<I", section(".dynsym"), 24 * (info >> 32))
    require(section(".dynstr")[off:].split(b"\0", 1)[0] == b"memcmp", "GLOB_DAT")
    require(imports(t)[0x63f0a50] == "_Unwind_Resume", "PLT")
    require(all(t.relative[k] == v for k, v in GOT.items()), "allocator")
    require(t.relative[0x64e4ea8] == 0x4524e40, "report")


def refs(t, a, body):
    ins = t.disassemble(a, body)
    return {k: va for k, (_, va) in operands(ins, a, a + len(body)).items()}


def chain(t, caller, prior, tag):
    body = t.body(caller)
    edges = refs(t, caller, body)
    require(len(body) == 1260 and edges[0x273] == prior and edges[0x292] == 0x643b2f0
            and edges[0x29d] == 0x64e4ea8 and edges[0x2b4] == 0x64df4a0, "record edges")
    site = location(t, edges[0x292])
    require(site == "hash_signature_tracker.rs:107:28", site)
    ops = {i.address-caller: i.mnemonic+" "+i.op_str for i in t.disassemble(caller, body)}
    require(ops[0x285] == f"jo {caller+0x2b8:#x}" and ops[0x296] == f"mov edi, {tag:#x}"
            and ops[0x2a6] == "shl r14, 5", "report guard or stride")
    return dict(va=hex(caller), sha256=sha(body), site=site, report_tag=tag,
                call=hex(caller+0x272), call_through_free=body[0x272:0x2b8].hex())


def measure(t, models):
    image = uw.Image(t.data)
    check_import(t)
    records = []
    raw = bytearray()
    compiled = []
    for name, code, fields, frame in models:
        compiled.append(dict(name=name, offset=len(raw), length=len(code), sha256=sha(code),
                             relocations=[r for r, _ in fields], symbols=[s for _, s in fields],
                             unwind=frame))
        raw.extend(code)

    def check(index, va, destinations):
        name, code, fields, frame = models[index]
        native = t.body(va)
        rows = compiled[index]["relocations"]
        cmp = compare(code, native, rows)
        require(cmp["relocation_qualified"], name)
        expected = {}
        for (r, sym), dest in zip(fields, destinations, strict=True):
            kind = 9 if dest in GOT or dest == MEMCMP else 4
            require(r["kind"] == kind and r["width"] == 4 and r["addend"] == -4, sym)
            if dest == MEMCMP:
                require(sym == "memcmp", sym)
            expected[r["offset"]] = dest
        require(refs(t, va, native) == expected, "edge mismatch")
        for off in expected:
            bad = bytearray(native)
            bad[off] ^= 1
            require(compare(code, bad, rows)["relocation_qualified"] and
                    refs(t, va, bad) != expected, "changed destination")
        bad = bytes([native[0] ^ 1]) + native[1:]
        require(not compare(code, bad, rows)["relocation_qualified"], "opcode mutation")
        target = image.frame(va)
        gaps = uw.differences(frame, target)
        if index == 4:
            require(gaps == ["personality"] and frame["personality"] == "rust_eh_personality"
                    and target["personality"] == "0x5cad7b0", "collector unwind")
            require(target["sites"] == [(0,528,0,0), (528,154,802,0), (682,158,0,0)], "LSDA")
        else:
            require(not gaps, gaps)
        require("range" in uw.differences(dict(frame, range=len(code)-1), target), "extent")
        print(hex(va), len(code), "raw", cmp["raw_equal_bytes"], "qualified",
              cmp["non_relocation_bytes"], "checked edges", len(expected), "unwind", gaps)
        records.append(dict(model=index, start=va, end=va+len(native), target_body_sha256=sha(native),
                            source_body_sha256=sha(code),
                            comparison=cmp, links={hex(k):hex(v) for k,v in expected.items()},
                            unwind=target))
        return records[-1]

    for (caller, prior, collector, tag) in LOOKUPS:
        rec = check(0, prior, [0x1d65b20, 0x24c9200, MEMCMP, 0x24c6b60, collector])
        rec["caller"] = chain(t, caller, prior, tag)
    for idx, addr, part in [(1,0x1d65b20,"search_tree"), (2,0x24c9200,"binary_search_by"),
                            (3,0x24c6b60,"binary_search_by")]:
        require(part in models[idx][0], part)
        check(idx, addr, [MEMCMP]*5 if idx == 3 else [])
    for (_, _, collector, _) in LOOKUPS:
        check(4, collector, COLLECT)
    require("spec_from_iter_nested" in models[4][0], "collector")
    for (_, sym), token in zip(models[4][2], ["4next17h", "handle_error", "_rjem_malloc",
            "4next17h", "do_reserve_and_handle", "handle_error", "_rjem_sdallocx",
            "_Unwind_Resume"], strict=True):
        require(token in sym, sym)
    require(models[4][2][3][1] == models[5][0], "same tree step")
    step = t.body(0x238d1b0)
    require((len(models[5][1]),len(step)) == (522,554), "revisit tree step")
    print("tree step 0x238d1b0 rejected 522 vs 554. Opcode, operand and range controls passed")
    return bytes(raw), dict(target_sha256=SHA, models=compiled, records=records,
                            rejected=dict(model=5,start=0x238d1b0,length=len(step),sha256=sha(step)))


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
    models = build()
    require(models == build(), "object builds differ")
    raw, doc = measure(t, models)
    output = (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()
    for filename, data in [("bodies.bin",raw),("census.json",output)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        saved = path.read_bytes()
        require(data == saved or (filename == "census.json" and
                stable_symbols(saved) == stable_symbols(data)), filename)
        print(filename, sha(saved))

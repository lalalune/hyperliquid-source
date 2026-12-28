"""RE-011 #3922. Static gas allowance comparison against Linux node #115. MIT."""
import argparse
import bisect
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone

sys.path.insert(0, "research/work-items/RE-011-i3922-call-result")
import check_result as r
from check_result import (ARC, SLOW, byte_progress, digest, direct, measure, name, readers,
                          registry, require, rpc, unwind)

HERE = Path(__file__).resolve().parent
BIN, DOC = HERE / "gas.bin", HERE / "records.json"
RUINT = Path("research/work-items/RE-002-node115-ruint-div-link")
GAS, BASIC, DIV, SLOT = 0x2a2fd10, 0x294e890, 0x144dde0, 0x64dfb80
SYMS = {GAS: "model::gas", BASIC: "model::lookup", SLOW: r.IMPORTS[ARC][1],
        DIV: "<ruint::Uint<256, 4>>::div_rem_by_ref"}
RUST = ["rustc", "+1.95.0"]


def dependencies(folder):
    home = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))
    macro = "ruint-macro-1.2.1.crate"
    sha = "48fd7bd8a6377e15ad9d42a8ec25371b94ddc67abe7c8b9127bec79bebaaae18"
    archive = next(p for p in (home/"registry/cache").glob("*/"+macro)
                   if digest(p.read_bytes()) == sha)
    packages = [(archive, sha), (RUINT/"ruint-1.20.0.crate",
                "f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970")]
    for path, expected in packages:
        require(digest(path.read_bytes()) == expected, "package")
        with tarfile.open(path) as f:
            f.extractall(folder, filter="data")
    commands = [
        RUST + ["--crate-name", "ruint_macro", "--edition=2021", "--crate-type", "proc-macro",
                "--extern", "proc_macro", "ruint-macro-1.2.1/src/lib.rs", "-O"],
        RUST + ["--crate-name", "ruint", "--edition=2024", "--crate-type", "rlib", "--extern",
                "ruint_macro=libruint_macro.so", "--cfg", 'feature="std"', "--cfg",
                'feature="alloc"', "ruint-1.20.0/src/lib.rs", "-O", "-C", "overflow-checks=yes"]]
    for cmd in commands:
        subprocess.run(cmd, cwd=folder, check=True)
    return dict(packages={p.name: h for p, h in packages}, commands=commands)


def compile_model(folder, mode):
    src = (r.PREV/"stage.rs").read_text(encoding="utf-8").split("struct Hook")[0]
    src = src.replace("mod jobs;", "").replace("task::Waker,", "").replace("any::Any,", "")
    src += (r.HERE/"output.rs").read_text(encoding="utf-8").split("type Storage")[0]
    src += (HERE/"gas.rs").read_text(encoding="utf-8")
    out = folder/mode
    out.mkdir()
    (out/"probe.rs").write_text(src, encoding="utf-8")
    cmd = RUST + ["--edition=2021", "--crate-type=rlib", "--crate-name=model", "-O", "-C",
                  "overflow-checks=yes", "-C", "codegen-units=16", "-C", "symbol-mangling-version=v0",
                  "--emit=obj", "-L", "..", "--extern", "ruint=../libruint.rlib"]
    if mode != "base":
        cmd.extend(["--cfg", mode])
    cmd.append("probe.rs")
    subprocess.run(cmd, cwd=out, check=True)
    funcs = {}
    for path in sorted(out.glob("*.o")):
        obj = unwind.Object(path.read_bytes())
        for f in obj.functions():
            symbol = name(f[0][0])
            if symbol in SYMS.values():
                a, = [a for a, s in SYMS.items() if s == symbol]
                require(a not in funcs, "ambiguous symbol")
                funcs[a] = (obj, *f)
    require(set(funcs) == set(SYMS), "missing symbol")
    return funcs, dict(command=cmd, source_sha256=digest(src.encode()))


def place(row, body, code):
    placed = bytearray(body)
    for field in row["relocations"]:
        off = field["offset"]
        require(body[off:off+4] == bytes(4) and field["addend"] == -4, "RELA")
        struct.pack_into("<i", placed, off, field["reference"]-row["start"]-off-4)
    require(placed == code, "placement")
    row["placed_sha256"] = digest(placed)


def bind(image, funcs, row, body, code):
    obj, _, sec, pos, _ = funcs[GAS]
    for field, ref, dest in zip(row["relocations"], [BASIC, ARC, SLOT], [BASIC, SLOW, DIV], strict=True):
        off = field["offset"]
        kind, index, add = obj.relocations(sec)[pos+off]
        text, _, sh, val, _ = obj.syms[index]
        if ref == BASIC:
            require(kind == 4 and funcs[BASIC][0] is obj and (sh, val) == funcs[BASIC][2:4],
                    "local Rust call boundary")
        else:
            require(kind == 9 and image.relative[ref] == dest and
                    obj.text(text) == funcs[dest][1][0], "GOT and source symbol")
        field.update(symbol=SYMS[dest], reference=ref, destination=dest)
    place(row, body, code)
    for j, field in enumerate(row["relocations"]):
        masks = row["relocations"]
        require(not byte_progress.compare(body, code, masks[:j]+masks[j+1:])["relocation_qualified"],
                "missing mask")
        bad = bytearray(code)
        bad[field["offset"]] ^= 8
        require(byte_progress.compare(body, bad, masks)["relocation_qualified"], "weak control")
        try:
            place(row, body, bad)
        except ValueError as error:
            require(str(error) == "placement", "unexpected rejection")
        else:
            raise ValueError("redirect accepted")


def witnesses(image, target, funcs):
    arc, body, code = measure(funcs[SLOW], SLOW, image, target)
    r.bind(image, funcs, arc, code)
    r.place(arc, body, code)
    obj, syms = funcs[SLOW][:2]
    elf = rpc.ELFFile(io.BytesIO(obj.data))
    table = elf.get_section_by_name(".gcc_except_table."+syms[0]).data()
    require(table == image.read(arc["lsda"], len(table), ".gcc_except_table"), "Arc LSDA")
    arc["lsda_hex"] = table.hex()
    div, body, code = measure(funcs[DIV], DIV, image, target)
    report = json.loads((RUINT/"linked-comparison.json").read_text(encoding="utf-8"))
    record, = [x for x in report["records"] if x["id"] == "node115-ruint-div-144dde0"]
    require(report["target_sha256"] == readers.SHA and record["unlinked_sha256"] == digest(body)
            and record["sha256"] == digest(code), "division provenance")
    for field, old in zip(div["relocations"], record["fields"], strict=True):
        require(all(field[k] == old[k] for k in ("offset", "kind", "addend")), "division field")
        field.update(reference=old["destination"], prior_name=old["name"])
    place(div, body, code)
    return [arc, div]


def build(image, target, controls=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        deps = dependencies(folder)
        funcs, command = compile_model(folder, "base")
        row, body, code = measure(funcs[GAS], GAS, image, target)
        bind(image, funcs, row, body, code)
        records = dict(target_sha256=readers.SHA, build=command, dependencies=deps,
                       records=[row], witnesses=witnesses(image, target, funcs))
        if controls:
            variants = {}
            for mode in ("shift", "reverse"):
                altered, info = compile_model(folder, mode)
                obj, _, sec, pos, length = altered[GAS]
                other, fields = obj.body(sec, pos, length)
                delta = None
                if length == len(body):
                    result = byte_progress.compare(other, code, row["relocations"])
                    require(not result["relocation_qualified"], "source control")
                    delta = result["non_relocation_difference_offsets"]
                variants[mode] = dict(**info, length=length, sha256=digest(other), differences=delta)
            records["controls"] = variants
    return records, body


def decode(image, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    end = image.fdes[start]
    code = image.read(start, end-start, ".text")
    ins = list(md.disasm_lite(code, start))
    require(sum(s for _, s, _, _ in ins) == len(code), "incomplete decode")
    return {a: (op, text) for a, _, op, text in ins}, dict(
        start=start, end=end, sha256=digest(code), instructions=len(ins))


def census(image, body, row):
    text = rpc.ELFFile(io.BytesIO(image.data)).get_section_by_name(".text")
    base, data = text["sh_addr"], text.data()
    starts = sorted(image.fdes)
    refs = {GAS: [], BASIC: []}
    for m in re.finditer(b"\xe8", data[:-4]):
        pos = m.start()
        site = base+pos
        dest = site+5+struct.unpack_from("<i", data, pos+1)[0]
        if dest in refs:
            start = starts[bisect.bisect_right(starts, site)-1]
            ins, _ = decode(image, start)
            require(ins[site] == ("call", hex(dest)), "undecoded rel32")
            refs[dest].append([start, site])
    require(refs[GAS] == [[0x2a07040, 0x2a0772e], [0x2a098b0, 0x2a0a5cc]], "rel32 callers")
    candidates = [a for a in starts if image.fdes[a]-a == len(body) and
                  base <= a and image.fdes[a] <= base+len(data)]
    matches = [a for a in candidates if byte_progress.compare(
        body, image.read(a, len(body), ".text"), row["relocations"])["relocation_qualified"]]
    require(matches == [GAS], "ambiguous masked body")
    return dict(text_va=base, text_size=len(data), rel32={hex(k): v for k, v in refs.items()},
                equal_length=len(candidates), matches=matches)


def evidence(image, target):
    calls = []
    for start, first, site, out, context, tx, bypass, success in [
            (0x2a07040, 0x2a076fd, 0x2a0772e, 0xe0, 0x968, 0xa00, 0x2a078ad, 0x2a0789e),
            (0x2a098b0, 0x2a0a588, 0x2a0a5cc, 0x410, 0x378, 0x610, 0x2a0a72f, 0x2a0a744)]:
        ins, meta = decode(image, start)
        require(direct(image, start, GAS, 1) == [site], "unexpected gas xrefs")
        for offset, reg, delta in [(out, "rdi", 24), (context, "rsi", 16), (tx, "rdx", 8)]:
            require(ins[site-delta] == ("lea", f"{reg}, [rsp + {offset:#x}]"), "call argument")
        require(ins[first] == ("mov", f"rax, qword ptr [rsp + {tx+80:#x}]") and
                ins[first+8] == ("or", f"rax, qword ptr [rsp + {tx+88:#x}]") and
                ins[first+16] == ("je", hex(bypass)), "price guard")
        test = site+5+(8 if out == 0x410 else 0)
        require(ins[test] == ("cmp", f"dword ptr [rsp + {out:#x}], 1") and
                ins[test+8] == ("jne", hex(success)), "failure tag")
        frame = target.frame(start)
        region, = [s for s in frame["sites"] if s[0] <= site-start < s[0]+s[1]]
        require(region[3] == 0 and start+region[2] in ins, "cleanup")
        calls.append(dict(**meta, site=site, fde=frame["fde"], lsda=frame["lsda_va"], region=region,
                          landing_pad=start+region[2], result=out, context=context, transaction=tx,
                          guard=first, bypass=bypass, success=success,
                          bytes=image.read(first, test+14-first, ".text").hex()))
    ins, lookup = decode(image, BASIC)
    require(lookup["end"] == 0x294ef80 and ins[0x294ea0e] == ("mov", "esi, 1") and
            ins[0x294ee61] == ("xor", "esi, esi") and
            ins[0x294ee63] == ("mov", "qword ptr [rdi], rsi") and
            ins[0x294ee9e] == ("mov", "dword ptr [rdi + 0x58], eax"), "reply layout")
    op = image.read(0x294ea51, 6, ".text")
    require(ins[0x294ea3c] == ("mov", "rsi, qword ptr [rbx + 0x90]") and
            op[:2] == b"\xff\x15" and 0x294ea57+struct.unpack_from("<i", op, 2)[0] == 0x64e6460
            and image.relative[0x64e6460] == 0x43c8f80, "backing lookup")
    lookup.update(fde=target.frame(BASIC)["fde"], slot=0x64e6460, destination=0x43c8f80,
                  reference=0x294ea51, call=op.hex(), matched=False)
    ins, meta = decode(image, GAS)
    checks = {0x2a2fd9e: ("cmp", "rax, 1"), 0x2a2fda2: ("jne", "0x2a2fe2f"),
              0x2a2fe91: ("jb", "0x2a2feda"), 0x2a2fe9d: ("jb", "0x2a2feda"),
              0x2a2fefe: ("mov", "ecx, 1"), 0x2a2ff4c: ("je", "0x2a2ffb0"),
              0x2a2ff98: ("mov", "r15, 0xffffffffffffffff"), 0x2a2ff9f: ("jne", "0x2a2ffa9"),
              0x2a2ffb5: ("xor", "r15d, r15d")}
    require(all(ins[k] == v for k, v in checks.items()), "boundary branch")
    require([k for k, (op, _) in ins.items() if op == "call"] ==
            [0x2a2fd44, 0x2a2fe24, 0x2a2ff7a], "unexpected call")
    return dict(callers=calls, lookup=lookup, branches={hex(k): v for k, v in checks.items()},
                instructions=meta["instructions"], resume=r.check_plt(image))


def register(row):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    ident = "node115-i3922-simulation-gas-2a2fd10"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and GAS < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    entry = dict(id=ident, component="evm-rpc", target="node115", start=GAS, end=row["end"],
                 label="Simulation gas allowance from balance and price (0x2a2fd10)",
                 target_body_sha256=row["target_body_sha256"],
                 source=dict(path=source, encoding="binary", offset=0,
                             body_sha256=row["source_body_sha256"]),
                 source_kind="Unplaced Rust simulation gas allowance with ruint 1.20.0",
                 boundary_basis="Full FDE, CFA, two simulation adapter xrefs and calls in rebuild.py",
                 evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([entry], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    doc, blob = build(image, target, True)
    controls = doc.pop("controls")
    require((doc, blob) == build(image, target), "two-build drift")
    doc.update(controls=controls, census=census(image, blob, doc["records"][0]),
               **evidence(image, target))
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        BIN.write_bytes(blob)
        DOC.write_bytes(data)
    require(BIN.read_bytes() == blob and DOC.read_bytes() == data, "packet drift")
    print("RE-011 #3922 Linux node #115", readers.SHA)
    print(*doc["build"]["command"])
    print("two builds agree", digest(blob))
    print("ELF VA end size raw outside fields RELA placed SHA-256")
    for role in ("records", "witnesses"):
        for row in doc[role]:
            print(role, hex(row["start"]), hex(row["end"]), row["bytes"], row["raw_equal_bytes"],
                  row["equal_non_relocation_bytes"], len(row["relocations"]), row["placed_sha256"])
    for ref in doc["callers"]:
        print("call tx context pad", *(hex(ref[k]) for k in ("site", "transaction", "context", "landing_pad")))
    print("equal length, qualified", doc["census"]["equal_length"], len(doc["census"]["matches"]))
    print("lookup unmatched", hex(BASIC), hex(doc["lookup"]["end"]))
    for mode, control in controls.items():
        print(mode, control["length"], control["differences"])
    print("rejected short FDE, opcode, each missing mask and redirect")
    if args.register:
        register(doc["records"][0])

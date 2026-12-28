"""RE-009 #3923. Live ready row conversion and failure paths. MIT."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REMAP, LOOKUP, SLOT = 0x2357040, 0x36ca940, 0x64e5068
OUTER, IO, INNER, VAR = 0x277e390, 0x277e780, 0x27831e0, 0x2780300
# Private instance of the RE-004 ELF extractor with the live copy's layout.
spec = importlib.util.spec_from_file_location("drop", HERE.parent / "RE-004-deploy-drop-115/verify.py")
drop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drop)
BASE = drop.BASE
drop.OUTER, drop.IO, drop.INNER, drop.VAR = OUTER, IO, INNER, VAR
drop.SIZES = {OUTER: 755, IO: 206, INNER: 226, VAR: 74}
drop.TABLES = {32: (0x5f57d8, 156), 83: (0x5f5a48, 26),
               367: (0x5f5b40, 7), 429: (0x5f5ab0, 36)}
drop.CALLS = {309: IO, 390: IO, 453: IO, 498: INNER, 574: VAR, 681: INNER}


# Adapted from RE-004-deploy-drop-115. Compile only, with the 120 B
# layout from the RE-005 query. Compare all four unlinked symbols twice.
def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        model = root / "model"
        (model / "src").mkdir(parents=True)
        for name in ("Cargo.toml", "Cargo.lock"):
            (model / name).write_bytes((BASE / name).read_bytes())
        tags = (BASE / "src/tags.rs").read_text(encoding="utf-8")
        assert tags.count("E0([u64; 13])") == 1
        tags = tags.replace("E0([u64; 13])", "E0([u64; 14])")
        decl = "pub struct V34 { s: Option<String>, x: Option<X> }"
        assert tags.count(decl) == 1
        (model / "src/tags.rs").write_text(tags.replace(
            decl, "pub mod v { use super::*; " + decl + " } pub use v::V34;"), encoding="utf-8")
        (model / "src/lib.rs").write_bytes((drop.HERE / "probe.rs").read_text(encoding="utf-8").split("#[test]")[0].encode() +
                                         b"const _: () = assert!(std::mem::size_of::<Error>() == 120);\n")
        env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "out"),
                   CFLAGS="-g0", CARGO_BUILD_JOBS="4")
        flags = ["--release", "--offline", "--locked"]

        def cargo(cmd, *extra):
            args = ["cargo", "+1.95.0", cmd, *flags, *extra]
            print(*args, flush=True)
            result = subprocess.run(args, cwd=model, env=env, stderr=subprocess.PIPE)
            if result.returncode:
                print(result.stderr.decode()[-3000:])
                result.check_returncode()

        def objects(label, *opts):
            cargo("build", *opts)
            lib = root / "out/release/libnode115_error_drop.a"
            files = subprocess.check_output(["ar", "t", lib], text=True).splitlines()
            dest = root / label
            dest.mkdir()
            names = [s for s in files if s.startswith("node115_error_drop-") and ".node115_error_drop." in s]
            assert names
            subprocess.run(["ar", "x", lib, *names], cwd=dest, check=True)
            return drop.extract(dest.glob("*.o"), label == "control")

        first = objects("first")
        cargo("clean", "-p", "node115_error_drop")
        assert first == objects("second")
        return first, objects("control", "--features", "control")


timers = runpy.run_path(str(HERE.parent / "RE-009-abci-replay-timers/measure.py"))
refs = timers["refs"]


def collector():
    # Reuse the allocator and the 418-tag layout probe. Change the payload
    # filler for a 120-byte result, as in the two-level lookup comparison.
    source = HERE.parent / "RE-009-node115-abci-executed-rows/probe/types.rs"
    head = source.read_text(encoding="utf-8").split("pub type Slot")[0]
    head = head.replace("align(16)", "align(8)").replace("[u64; 12]", "[u64; 14]")
    head = head.replace("112-byte", "120-byte")
    with tempfile.TemporaryDirectory(dir="work") as temp:
        root = Path(temp)
        (root / "probe.rs").write_text(head + (HERE / "remap.rs").read_text(encoding="utf-8"), encoding="utf-8")
        cmd = ["rustc", "+1.95.0", "--edition=2024", "-Awarnings", "-O", "-Clto=thin",
               "-Coverflow-checks=yes", "--emit=obj", "-Ccodegen-units=6", "probe.rs"]
        print(*cmd)
        subprocess.run(cmd, cwd=root, check=True)
        item, = timers["functions"](sorted(root.glob("probe.probe*.o")), "9from_iter")
        return item


def check_drops(t):
    rows, control = build()
    frames = drop.u.Frames(drop.d.read_target(t.data))
    assert len(bytes.fromhex(control[OUTER]["body"])) == 842
    assert timers["imports"](t)[drop.RESUME] == "_Unwind_Resume"
    assert t.relative[drop.FREE] == 0x635de30
    result = []
    for a, size in drop.SIZES.items():
        row = rows[a]
        native = frames.get(a)
        target = t.body(a)
        body = bytes.fromhex(row["body"])
        assert len(target) == native["size"] == len(body) == size
        pad = drop.u.compare(native, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]),
                             None if row["lsda"] is None else bytes.fromhex(row["lsda"]))
        assert pad == (4 if a == INNER else 0)
        rels = row["relocations"]
        assert len(rels) == {OUTER: 16, IO: 5, INNER: 4, VAR: 2}[a]
        metrics = drop.compare(body, target, rels)
        assert metrics["relocation_qualified"]
        dests = drop.destinations(frames, rows, a, target)
        assert refs(t, a) == {int(k): int(v, 16) for k, v in dests.items()}
        placed = bytearray(body)
        for r in rels:
            p = r["offset"]
            assert r["width"] == 4 and body[p:p+4] == bytes(4)
            struct.pack_into("<i", placed, p, int(dests[str(p)], 16) - a - p - 4)
        assert placed == target
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            if drop.compare(body, bad, rels)["relocation_qualified"]:
                try:
                    drop.destinations(frames, rows, a, bad)
                except AssertionError:
                    continue
                raise AssertionError(("accepted modified operand", hex(a), i))
        result.append(dict(row, fde=t.fdes[a], comparison=metrics, cfi_padding=pad,
                           destinations=dests, native_sha256=sha256(target).hexdigest()))
        print(hex(a), size, "raw", metrics["raw_equal_bytes"], "outside",
              metrics["equal_non_relocation_bytes"], "placed", size, "flips rejected", size)
    labels = rows[OUTER]["data"]["32"]["table"]
    for tag in (152, 155):
        assert labels[tag-61] == 0x1ba
        labels[tag-61] = labels[62-61]
        try:
            drop.destinations(frames, rows, OUTER, t.body(OUTER))
        except AssertionError:
            labels[tag-61] = 0x1ba
        else:
            raise AssertionError("accepted tag redirection")
    assert t.read(OUTER + 0x1ba, 6).hex() == "5b415e415fc3"
    print("225 table entries, 152/155 return, redirects to tag 62 rejected, control 842 vs 755")
    return result, control[OUTER]


def copies(t, body, first, native):
    """Follow byte origins through the two straight-line successful row copies.
    Stop at the argument to malloc or the capacity check, before any calls.
    """
    from capstone.x86_const import X86_OP_MEM, X86_OP_REG
    start, end = ((0x2357201, 0x23572d7 if native else 0x23572eb) if first
                  else (0x2357701, 0x23577d0))
    addr = 0x92 if native else 0x19a
    if first:
        value, out = (0x220, 0x90) if native else (0x230, 0x280)
    else:
        value, out = (0x120, 0x270) if native else (0xb0, 0x2e0)
    regs, pointers, mem = {}, {"rsp": 0}, {}
    for at, n, name in [(addr, 20, "address"), (value, 72, "value")]:
        for i in range(n):
            mem[at+i] = (name, i)

    def where(op):
        assert op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment
        return pointers[ins.reg_name(op.mem.base)] + op.mem.disp

    def reg(op):
        assert op.type == X86_OP_REG
        return {"eax": "rax", "ecx": "rcx", "edx": "rdx"}.get(ins.reg_name(op.reg), ins.reg_name(op.reg))

    seq = t.disassemble(start, body[start-REMAP:end-REMAP])
    assert seq[-1].address + seq[-1].size == end
    for ins in seq:
        dst, src = ins.operands
        if ins.mnemonic == "lea":
            pointers[reg(dst)] = where(src)
            continue
        assert ins.mnemonic in ("mov", "movaps", "movups") and src.size == dst.size
        if src.type == X86_OP_MEM:
            pos = where(src)
            pointers.pop(reg(dst), None)
            regs[reg(dst)] = [mem.get(pos+i) for i in range(src.size)]
        else:
            pos = where(dst)
            data = regs[reg(src)]
            assert len(data) == dst.size
            mem.update(enumerate(data, pos))
    for lo, n, name in [(0, 20, "address"), (24, 72, "value")]:
        assert [mem.get(out+lo+i) for i in range(n)] == [(name, i) for i in range(n)], name
    return dict(begin=hex(start), end=hex(end), address=addr, value=value, output=out,
                instructions=[i.mnemonic+" "+i.op_str for i in seq])
def paths(t):
    sites = []
    for a, tree, query in [(0x24a8510, False, 0x28ae260), (0x24a7ef0, False, 0x28ae690),
                           (0x239c8a0, True, 0x28ae260), (0x239b320, True, 0x28ae690)]:
        r = refs(t, a)
        assert r[1228 if tree else 457] == query
        call = 1552 if tree else 1177
        assert r[call] == REMAP and r[call+23] == 0x2dafd30
        base, epoch, off = (24, 152, 0x564) if tree else (16, 136, 0x25c)
        code = t.body(a)
        assert len(code) == (2059 if tree else 1562)
        seq = t.disassemble(a, code)
        lines = {i.address: i.mnemonic+" "+i.op_str for i in seq}
        assert lines[a+off] == "mov rcx, qword ptr [rax + 0x58]"
        assert lines[a+off+4] == f"mov qword ptr [rsp + {epoch:#x}], rcx"
        pos = a+call-1
        assert lines[pos-33] == f"mov qword ptr [rsp + {base+72:#x}], rax"
        assert lines[pos-28] == f"lea rax, [rsp + {epoch:#x}]"
        assert lines[pos-20] == f"mov qword ptr [rsp + {base+80:#x}], rax"
        assert lines[pos-5] == f"lea rsi, [rsp + {base:#x}]"
        sites.append(dict(fde=t.fdes[a], query=hex(query), call=hex(pos),
                          anchors={hex(k): v for k, v in lines.items()
                                   if a+off <= k <= a+off+4 or pos-33 <= k <= pos+23}))
    assert t.relative[SLOT] == LOOKUP
    assert len(t.body(LOOKUP)) == 582
    lookup = {i.address: i.mnemonic+" "+i.op_str for i in t.disassemble(LOOKUP, t.body(LOOKUP))}
    tags = {0x36caa1f: 155, 0x36cab5c: 418, 0x36cab6a: 152}
    for pc, tag in tags.items():
        assert lookup[pc] == f"mov word ptr [r13], {tag:#x}"
    assert lookup[0x36caa26] == "mov qword ptr [r13 + 8], 0"
    assert lookup[0x36cab4f] == "mov dword ptr [r13 + 0x12], eax"
    assert lookup[0x36cab57] == "movups xmmword ptr [r13 + 2], xmm0"
    print("Four callers pass registry and epoch pointer. Slot", hex(SLOT), "->", hex(LOOKUP), tags)
    return dict(callers=sites, lookup=t.fdes[LOOKUP], tags=tags,
                lookup_exits={hex(k): v for k, v in lookup.items() if k in tags or k >= 0x36cab36 or k == 0x36caa26})


def check_remap(t, code, compiled):
    s = 0x198 if compiled else 0x90
    decoded = t.disassemble(REMAP, code)
    lines = {i.address: i.mnemonic+" "+i.op_str for i in decoded}
    assert lines[0x2357062] == f"lea r14, [rsp + {s:#x}]"
    assert lines[0x23570c3] == "imul rax, rcx, 0x68"
    assert lines[0x235740d if compiled else 0x23573fd] == "imul rax, rcx, 0x68"
    assert lines[0x2357626] == "imul rcx, rbx, 0x68"
    assert lines[0x23571d5 if compiled else 0x23571b5] == "mov rsi, qword ptr [r15 + 0x48]"
    assert lines[0x23571d9 if compiled else 0x23571b9] == "mov rax, qword ptr [r15 + 0x50]"
    assert lines[0x23571dd] == lines[0x235759c] == "mov rcx, qword ptr [rax]"
    assert lines[0x23576ab] == "mov rcx, qword ptr [r12]"
    assert lines[0x2357346 if compiled else 0x2357332] == "mov qword ptr [rsp + 0x10], 4"
    assert lines[0x2357359 if compiled else 0x2357345] == "mov qword ptr [rsp + 0x20], 1"
    for call, hit, error in [(0x23571e6, 0x2357201, 0x23571f7),
                             (0x23575af, 0x2357701, 0x23575c9),
                             (0x23576c2, 0x23576f0, 0x23576dc)]:
        assert lines[call] == ("call rbx" if call != 0x23576c2 else
                               ("call qword ptr [rip]" if compiled else "call qword ptr [rip + 0x418d9a0]"))
        cmp = call + (6 if call == 0x23576c2 else 2)
        assert lines[cmp] == f"cmp word ptr [rsp + {s:#x}], 0x1a2"
        assert lines[cmp+10] == f"je {hit:#x}"
        if error == 0x23571f7:
            assert lines[error-3] == "mov rdi, r14"
        else:
            assert lines[error-8] == f"lea rdi, [rsp + {s:#x}]"
        assert lines[error] == f"call {(error+5 if compiled else OUTER):#x}"
    assert lines[0x23571fc] == "jmp 0x2357080"
    assert lines[0x23575d7] == ("jne 0x2357480" if compiled else "jne 0x2357470")
    assert lines[0x23575dd] == ("jmp 0x23573ca" if compiled else "jmp 0x23573ba")
    assert lines[0x23576e5] == "jb 0x2357610"
    assert lines[0x23576eb] == "jmp 0x2357910"
    assert lines[0x23572eb if compiled else 0x23572d7] == "mov edi, 0x180"
    assert lines[0x23577e6] == "mov r8d, 0x60"
    assert lines[0x235785f] == "inc rsi"
    return [copies(t, code, first, not compiled) for first in (True, False)]


def report(t):
    native = t.body(REMAP)
    assert len(native) == 2501
    name, body, fields = collector()
    assert collector() == (name, body, fields) and len(body) == len(native)
    target = refs(t, REMAP)
    assert [target[k] for k in (53, 1054, 1668, 1725)] == [SLOT]*4
    assert [target[k] for k in (440, 1418, 1693)] == [OUTER]*3
    assert target[670] == 0x64df480 and t.relative[target[670]] == 0x6355830
    assert target[1970] == 0x231e050
    assert target[1086] == target[247] == 0x24444f0
    symbols = {r["offset"]: sym for r, sym in fields}
    assert all(symbols[k] == "lookup" for k in (53, 1070, 1668, 1725))
    assert len({symbols[k] for k in (440, 1418, 1693)}) == 1 and "drop" in symbols[440]
    shifts = [(x, y) for x, y in zip(sorted(target), sorted(symbols), strict=True) if x != y]
    assert shifts == [(670, 690), (1054, 1070), (1086, 1102)]
    metrics = drop.compare(body, native, [r for r, _ in fields])
    assert not metrics["relocation_qualified"]
    print("Collector raw", metrics["raw_equal_bytes"], "of", len(body), "offset shifts", shifts)
    native_rows = check_remap(t, native, False)
    object_rows = check_remap(t, body, True)
    for pc in (0x23571e8, 0x23575b1, 0x23576c8, 0x235720f, 0x235771e):
        ins = next(i for i in t.disassemble(REMAP, native) if i.address == pc)
        bad = bytearray(native)
        bad[pc-REMAP+(ins.imm_offset if ins.mnemonic == "cmp" else ins.disp_offset)] ^= 1
        try:
            check_remap(t, bad, False)
        except AssertionError:
            continue
        raise AssertionError(("accepted mutation", hex(pc)))
    print("First and later row origins agree on 20+72 bytes each. Rejected 3 tag and 2 copy changes.")
    ranges = [(0x23571b5, 0x2357201), (0x23572d7, 0x23572eb), (0x2357332, 0x2357364),
              (0x235756f, 0x23575e2), (0x23576ab, 0x2357701), (0x23577d0, 0x23577f6),
              (0x235785f, 0x235789d), (0x235789d, 0x23578be)]
    anchors = {hex(i.address): [i.bytes.hex(), i.mnemonic, i.op_str]
               for i in t.disassemble(REMAP, native) if any(lo <= i.address < hi for lo, hi in ranges)}
    doc = dict(target_sha256=SHA, **paths(t), anchors=anchors, remap=t.fdes[REMAP], target_refs=target,
               target_sha256_remap=sha256(native).hexdigest(), symbol=name, fields=fields,
               source_body=body.hex(), comparison=metrics, shifts=shifts,
               target_copies=native_rows, object_copies=object_rows)
    doc["drops"], doc["control"] = check_drops(t)
    return (json.dumps(doc, indent=2)+"\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = timers["Target"]()
    assert args.target.read_bytes() == t.data and sha256(t.data).hexdigest() == SHA
    print("RE-009 #3923 Linux x86-64 node #115", SHA, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    data = report(t)
    path = HERE / "compiled.json"
    if args.write:
        path.write_bytes(data)
    assert data == path.read_bytes()
    print(path.name, sha256(data).hexdigest())

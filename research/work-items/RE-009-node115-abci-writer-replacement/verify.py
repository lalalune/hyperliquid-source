"""RE-009 #3923. RecordWriter replacement in the ABCI event loop."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
BASE = Path("src/node115-base").resolve()
prior = ITEMS / "RE-009-node115-abci-pending-receipts/verify.py"
spec = importlib.util.spec_from_file_location("pending", prior)
pending = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pending)
stream, d, require = pending.stream, pending.d, pending.require
RELEASE, OPTION, BUFFER, PARENT = 0x2df6940, 0x2dd9980, 0x2337a10, 0x2d23610
CLOSE = ("close", 9, 0x64dfe78)
DROP = ("BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 4, BUFFER)
FREE = pending.FREE
OPTION_NAME = "Option$LT$std..io..buffered..bufwriter..BufWriter$LT$std..fs..File"
FIELDS = {
    RELEASE: [("5liner5Liner6writer", 4, 0x14c3950), ("9flush_buf", 4, 0x1533e80),
              ("drop_in_place$LT$std..io..error..Error", 4, 0x14c4d00), DROP, FREE, CLOSE,
              FREE, FREE, CLOSE, (OPTION_NAME, 4, OPTION), FREE, pending.RESUME, pending.CLEAN],
    OPTION: [DROP, FREE, CLOSE, FREE, CLOSE, pending.RESUME],
}
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e0020: 0x14c3b30,
         0x64e0990: 0x1629690, 0x64e0f80: 0x1546570, 0x64e0f88: 0x64ffe50,
         0x64df578: 0x5caa040, 0x64df570: 0x16817e0}
IMPORTS = {0x64dfe78: "close", 0x64dffc0: "write", 0x64dffc8: "__errno_location",
           0x64df568: "memmove"}
MODULES = ["cadence.rs", "liner.rs", "record_writer.rs"]
FLAGS = ["--edition=2024", "-O", "-Coverflow-checks=yes", "--emit=obj",
         "-Clto=thin", "-Ccodegen-units=2", "-Adead_code"]


def deps():
    root = Path("work/base16").resolve()
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", BASE / "Cargo.toml",
                    "--offline", "--locked", "--release", "-j4", "--target-dir", root],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin",
                            CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true"), check=True)
    path = root / "release/deps"
    allocator = pending.dependencies()
    args = ["-Ldependency=" + str(path), *allocator[:2], *allocator[-2:]]
    for name in ("node115_base", "anyhow", "chrono"):
        lib, = path.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    return args


def build(args, limit):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for src in [HERE / "release.rs", *(BASE / "src" / m for m in MODULES)]:
            (Path(tmp) / src.name).write_bytes(src.read_bytes())
        subprocess.run(["rustc", "+1.95.0", *FLAGS, f"-Cllvm-args=-import-instr-limit={limit}",
                        *args, "release.rs"], cwd=tmp, check=True)
        objects = [d.Object(p.read_bytes()) for p in Path(tmp).glob("release.release.*.o")]
        out = {}
        for va, label in [(RELEASE, "record_writer..RecordWriter"), (OPTION, OPTION_NAME)]:
            fn, = [(obj, *f) for obj in objects for f in obj.functions if label in f[0]]
            out[va] = pending.extract(*fn)
        return out


def census(node, rec):
    src = bytes.fromhex(rec["body"])
    refs = rec["relocations"]
    starts = [p for p, q in node.fde_ends.items() if q - p == len(src)]
    hits = {}
    for p in starts:
        off = node.offset(p)
        body = node.blob[off:off+len(src)]
        if d.compare(src, body, refs)["relocation_qualified"]:
            hits[hex(p)] = [hex(p + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0])
                            for r in refs]
    same = [k for k, v in hits.items() if v == hits[hex(rec["start"])]]
    print(hex(rec["start"]), "same size", len(starts), "same shape", len(hits), "same bindings", same)
    return dict(eligible=len(starts), hits=hits)


def bindings(node):
    require(all(stream.imported(node, p) == s.encode() for p, s in IMPORTS.items()), "imports")
    offset = node.offset(0x63f0a50)
    require(node.blob[offset:offset+2] == b"\xff\x25", "PLT")
    slot = 0x63f0a56 + struct.unpack_from("<i", node.blob, offset + 2)[0]
    rela = node.named[".rela.plt"]
    info, = [i for p, i, a in struct.iter_unpack("<QQq", node.blob[rela["offset"]:rela["offset"]+rela["size"]])
             if p == slot and a == 0]
    sym = node.named[".dynsym"]["offset"] + (info >> 32) * 24
    start = node.named[".dynstr"]["offset"] + struct.unpack_from("<I", node.blob, sym)[0]
    require(info & 0xffffffff == 7 and node.blob[start:node.blob.index(b"\0", start)] == b"_Unwind_Resume",
            "resume")
    rel = node.relative()
    data = {}
    for addr, message, line, col in [
        (0x642d4a8, "failed to write the buffered data", 23, 0),
        (0x64c34d0, "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/io/buffered/bufwriter.rs", 211, 29),
        (0x64c3960, "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/slice/index.rs", 1020, 51),
    ]:
        length, a, b = struct.unpack_from("<QII", node.blob, node.offset(addr)+8)
        pos = node.offset(rel[addr])
        require((node.blob[pos:pos+length], a, b) == (message.encode(), line, col), "static data")
        data[hex(addr)] = [hex(rel[addr]), message, a, b]
    return dict(plt_slot=hex(slot), imports={hex(k): v for k, v in IMPORTS.items()}, data=data)


def buffer(node):
    path = ITEMS / "RE-002-node115-rust-vendor-wave5-census"
    r = json.loads((path / "census.json").read_text())["records"][128]
    target = pending.native(node, BUFFER)
    start = r["source_offset"]
    src = (path / "bodies.bin").read_bytes()[start:start+len(target)]
    require(r["start"] == BUFFER and r["end"] == BUFFER + len(target) and DROP[0] in r["symbol"]
            and d.digest(src) == r["source_body_sha256"] and d.digest(target) == r["target_body_sha256"], "vendor")
    refs = r["relocations"]
    destinations = [0x64dffc0, 0x64dffc8, 0x2308f50, 0x64df568, 0x642d4a8, 0x64df568,
                    0x642d4a8, 0x2308f50, 0x64c34d0, 0x64df570, 0x64c3960, 0x64df570,
                    0x64c3960, 0x64df570, 0x64df578, 0x63f0a50, 0x64df4c0]
    placed = bytearray(src)
    for ref, dest in zip(refs, destinations, strict=True):
        p = ref["offset"]
        require(ref["width"] == 4 and ref["addend"] == -4 and src[p:p+4] == bytes(4), "vendor field")
        struct.pack_into("<i", placed, p, dest - BUFFER - p - 4)
    require(placed == target, "vendor placement")
    metrics = d.compare(src, target, refs)
    print("0x2337a10 prior vendor build", metrics["raw_equal_bytes"], "raw of 482, 17 placements")
    return dict(source=r["source_body_sha256"], destinations=list(map(hex, destinations)), comparison=metrics)


# Abstract only the flags set by tests in this loop. Calls return normally.
def route(ins, present, path, local, shared, after, error):
    taken = {0x2d24a0b: present, 0x2d24a10: path is None, 0x2d24a19: path == 0,
             0x2d24a43: path is None, 0x2d24b4b: not local, 0x2d24b5d: not shared,
             0x2d24b71: not after, 0x2d24b8a: not error}
    pc = 0x2d249f5
    effects = []
    for _ in range(110):
        if pc == 0x2d24980:
            return effects
        i = ins[pc]
        if i.mnemonic == "call":
            if "rip" in i.op_str:
                effects.append(hex(pc + i.size + i.disp))
            else:
                effects.append(i.op_str)
        if pc in (0x2d24acf, 0x2d24b39):
            effects.append("replace" if pc == 0x2d24acf else "timestamp")
        if i.mnemonic.startswith("j"):
            if i.mnemonic == "jmp" or taken[pc]:
                pc = int(i.op_str, 16)
                continue
        pc += i.size
    raise ValueError("loop boundary")


def trace(blob):
    import itertools
    cs = d.capstone.Cs(d.capstone.CS_ARCH_X86, d.capstone.CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(blob, PARENT)}
    rows = [[hex(pc), i.bytes.hex(), i.mnemonic, i.op_str] for pc, i in ins.items()
            if pc in (0x2d23944, 0x2d24240) or 0x2d24952 <= pc < 0x2d24ba4]
    tests = {
        0x2d24964: "add r13, 0x2c8", 0x2d24980: "add r15, 0x68",
        0x2d249fd: "movabs rax, 0x8000000000000000", 0x2d24a07: "cmp qword ptr [r13], rax",
        0x2d24a0d: "cmp rsi, rax", 0x2d24a16: "test rsi, rsi", 0x2d24a40: "cmp rsi, rax",
        0x2d24a95: "mov rdi, r13", 0x2d24b0f: "mov rdi, r13",
        0x2d24b44: "cmp byte ptr [rax + 0x32a], 0", 0x2d24b5b: "test al, al",
        0x2d24b63: "movabs rax, 0x8000000000000000", 0x2d24b6d: "cmp qword ptr [r13], rax",
        0x2d24b87: "test rax, rax",
    }
    for pc, text in tests.items():
        require(ins[pc].mnemonic + " " + ins[pc].op_str == text, "predicate")
    for pc in (0x2d24a0b, 0x2d24a10, 0x2d24a19, 0x2d24a43, 0x2d24b4b, 0x2d24b5d, 0x2d24b71, 0x2d24b8a):
        require(ins[pc].mnemonic == ("jne" if pc == 0x2d24a0b else "je"), "branch")
    # Track all five 16-byte moves, including the trailing chunk stored first.
    regs, copies = {}, []
    for pc, i in ins.items():
        if 0x2d24a9d <= pc < 0x2d24ad5:
            require(i.mnemonic in ("movups", "movdqu"), "writer copy")
            dst, src = i.op_str.split(", ")
            if dst.startswith("xmmword"):
                require("[r13" in dst, "copy destination")
                copies.append((regs[src], i.disp))
            else:
                require("[rsp" in src, "copy source")
                regs[dst] = i.disp
    require(sorted(copies) == [(0x30 + i, i) for i in range(0, 80, 16)], "writer range")
    paths = []
    for args in itertools.product([False, True], [None, 0, 1], *([[False, True]] * 4)):
        present, path, local, shared, after, error = args
        expected = []
        if present:
            if path is not None:
                expected += ["0x64e0020", hex(RELEASE), "replace"]
            expected += ["0x25f4be0", "timestamp"]
            if local and shared and after:
                expected += ["0x14c3950", "0x1533e80"]
                if error:
                    expected.append("0x14c4d00")
        elif path:
            expected.append("0x64df4a0")
        require(route(ins, *args) == expected, "route")
        paths.append(expected)
    return dict(parent_sha256=d.digest(blob), instructions=rows, copies=copies,
                paths=sorted(set(map(tuple, paths))), cases=len(paths))


def caller(node):
    blob = pending.native(node, PARENT)
    result = trace(blob)
    for pc in (0x2d24a0b, 0x2d24a43, 0x2d24a98, 0x2d24b1a, 0x2d24b4b, 0x2d24b5d, 0x2d24aa2):
        bad = bytearray(blob)
        pos = pc - PARENT
        bad[pos + (4 if pc == 0x2d24aa2 else int(bad[pos] in (0x0f, 0xe8)))] ^= 1
        try:
            trace(bad)
        except ValueError as exc:
            require(str(exc) in ("branch", "route", "writer range"), str(exc))
        else:
            raise ValueError("accepted caller mutation")
    print(result["cases"], "cases,", len(result["paths"]), "effect sequences, 80 B replacement, 7 mutations rejected")
    return result


def predict(node, rows):
    # Work from the earlier placement and the cleanup, without reading the
    # normal call displacement. The old nearest-helper selection is an input.
    path = ITEMS / "RE-001-node115-alt-line-writer-placements"
    rec = json.loads((path / "records.json").read_text())["records"][5]
    require(rec["start"] == RELEASE and rec["prior_body_sha256"] == d.digest(bytes.fromhex(rows[RELEASE]["body"])),
            "prior rebuild")
    field, = rec["relocations"]
    require((field["offset"], field["kind"], field["addend"]) == (61, 4, -4), "held-out field")
    child, = [r for r in rec["placements"] if r["offset"] == 175 and r["rule"] == "nearest"]
    require(child["destination"] == OPTION, "cleanup binding")
    ref = rows[OPTION]["relocations"][0]
    require(ref["symbol"] == rows[RELEASE]["relocations"][3]["symbol"] and ref["offset"] == 23,
            "common BufWriter drop")
    predicted = OPTION + 27 + struct.unpack_from("<i", pending.native(node, OPTION), 23)[0]
    require(predicted == BUFFER, "shared destination")
    off = rec["source_offset"]
    prior_code = (path / "linked-code.bin").read_bytes()[off:off+213]
    require(d.digest(prior_code) == rec["source_body_sha256"] and prior_code[61:65] == bytes(4), "prior bytes")
    def complete(dest):
        return prior_code[:61] + struct.pack("<i", dest - RELEASE - 65) + prior_code[65:]
    body = pending.native(node, RELEASE)
    require(complete(predicted) == body, "held-out prediction")
    other = 0x41d42a0
    require(node.fde_ends[other] - other == 482 and complete(other) != body, "other buffer destructor")
    print("Prior +61 from cleanup +23:", hex(predicted), "213/213 placed, alternate 0x41d42a0 rejected")
    return dict(inherited=child, destination=hex(predicted), prior=d.digest(prior_code), placed=d.digest(body))


def main(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux node #115", d.SHA)
    pending.EXTENTS.update({RELEASE: 213, OPTION: 103, BUFFER: 482})
    pending.FIELDS.update(FIELDS)
    stream.SLOTS = SLOTS
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "rustc")
    libraries = deps()
    print("rustc +1.95.0", *FLAGS, "-Cllvm-args=-import-instr-limit={8,10} release.rs")
    rows = build(libraries, 8)
    require(rows == build(libraries, 8), "build drift")
    require(rows[RELEASE]["relocations"][9]["symbol"] == ".text." + rows[OPTION]["symbol"], "unwind edge")
    prediction = predict(node, rows)
    records = [pending.verify_body(node, p, rows[p], 2) for p in [RELEASE, OPTION]]
    records[0]["source_offset"] = 0
    wide = build(libraries, 10)
    sizes = [len(bytes.fromhex(wide[p]["body"])) for p in [RELEASE, OPTION]]
    require(sizes == [132, 125], "extent controls")
    print("Rejected limit 10", sizes, "vs [213, 103], opcode changes and all 19 placement mutations")
    sources = [BASE / "src" / m for m in MODULES] + [BASE / "Cargo.lock", HERE / "release.rs",
               prior, stream.HARNESS / "Cargo.lock"]
    result = dict(target_sha256=d.SHA, records=records, compiler=compiler, capstone=d.capstone.__version__,
                  inputs={str(p.relative_to(BASE) if p.is_relative_to(BASE) else p.name if p.parent == HERE else p.relative_to(ITEMS)): d.digest(p.read_bytes()) for p in sources},
                  prediction=prediction, control=wide, census=[census(node, r) for r in records],
                  dynamic=bindings(node), vendor=buffer(node), loop=caller(node))
    for file, blob in [("compiled.json", (json.dumps(result, indent=2) + "\n").encode()),
                       ("body.bin", bytes.fromhex(records[0]["body"]))]:
        if args.write:
            (HERE / file).write_bytes(blob)
        require((HERE / file).read_bytes() == blob, file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=d.NODE)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args())

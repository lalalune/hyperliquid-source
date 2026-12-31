"""RE-009 #3923. ABCI pending queue to executed rows on Linux node #115."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
STREAM = ROOT / "research/work-items/RE-010-node115-stream-action-caller"
spec = importlib.util.spec_from_file_location("stream", STREAM / "verify.py")
stream = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stream)
d = stream.d
require = d.require
COLLECT, FOLD, DRAIN, OUTPUT = 0x231BF90, 0x27048A0, 0x28291E0, 0x2312100
CLEAN = ("16panic_in_cleanup", 9, 0x64DF4C0)
RESUME = ("_Unwind_Resume", 4, 0x63F0A50)
ACTION = ("drop_in_place$LT$probe..Action$GT$", 4, 0x277EAB0)
FREE = ("_rjem_sdallocx", 9, 0x64DF4A0)
FIELDS = {
    COLLECT: [("12handle_error", 9, 0x64DF498), ("_rjem_malloc", 9, 0x64DF480),
              ("Iterator$GT$4fold17h", 4, FOLD), ("Vec$LT$probe..Receipt$GT$", 4, OUTPUT),
              ("IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 4, DRAIN), RESUME, CLEAN],
    DRAIN: [ACTION, FREE, ACTION, FREE, RESUME, CLEAN],
    FOLD: stream.FIELDS,
}
SLOTS = {**stream.SLOTS, 0x64DF498: 0x141E264, 0x64DF480: 0x6355830,
         0x64DF4A0: 0x635DE30, 0x64E4F00: 0x3BED8A0}
EXTENTS = {COLLECT: 291, DRAIN: 194, FOLD: 1455, OUTPUT: 209, 0x2D23610: 8204}
FLAGS = ["--crate-type=bin", "--edition=2021", "--emit=obj", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Clto=thin", "--crate-name=probe", "-Awarnings"]


def native(node, start):
    lo, hi = node.exact_fde(start)
    require((lo, hi) == (start, start + EXTENTS[start]), "FDE")
    pos = node.offset(start)
    return node.blob[pos:pos+hi-lo]


def source():
    # Use the same layout, service boundaries and dispatch function as RE-010.
    text = (STREAM / "main.rs").read_text()
    left, right = text.index("    /// The compared"), text.index("/// Other uses")
    text = text[:left] + "}\n" + (HERE / "pending.rs").read_text() + text[right:]
    left, right = text.index("    let mut out"), text.index("    black_box(&out)")
    return text[:left] + """    black_box(Vec::<Receipt>::try_reserve_exact as fn(&mut _, _) -> _);
    let out = ex.pending(black_box(Vec::new()));
""" + text[right:]


def dependencies():
    root = ROOT / "work/abci15target"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-p", "probe"],
                   cwd=STREAM / "harness", check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(root), CARGO_BUILD_JOBS="4"))
    deps = root / "release/deps"
    args = ["-L", f"dependency={deps}"]
    for name in stream.CRATES:
        lib, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    return args


def extract(obj, name, idx, offset, size):
    text = obj.sections[idx]["name"]
    body = obj.data[text]
    require(offset == 0 and size == len(body) and text == ".text." + name, "section")
    refs = [dict(offset=p, width=4, kind=k, addend=a, symbol=s)
            for p, k, s, a in obj.relocations(text)]
    frame = obj.data[".eh_frame"]
    fields = list(obj.relocations(".eh_frame"))
    pc, = [p for p, k, s, a in fields if (k, s, a) == (2, text, 0)]
    table = ".gcc_except_table." + name
    require((pc + 9, 2, table, 0) in fields and ".rela" + table not in obj.data, "LSDA")
    length, = struct.unpack_from("<I", frame, pc - 8)
    return dict(symbol=name, body=body.hex(), relocations=refs,
                object_fde=frame[pc-8:pc-4+length].hex(), lsda=obj.data[table].hex())


def build(deps, count):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        (Path(tmp) / "main.rs").write_text(source())
        (Path(tmp) / "types.rs").write_bytes((STREAM / "types.rs").read_bytes())
        subprocess.run(["rustc", "+1.95.0", *FLAGS, f"-Ccodegen-units={count}",
                        *deps, "main.rs"], cwd=tmp, check=True)
        units = {}
        for path in Path(tmp).glob("probe.probe.*.rcgu.o"):
            obj = d.Object(path.read_bytes())
            for fn in obj.functions:
                units[fn[0]] = (obj, *fn)
        name, = [n for n in units if "SpecFromIterNested" in n]
        collector = extract(*units[name])
        records = {COLLECT: collector}
        for index, dest in [(2, FOLD), (3, OUTPUT), (4, DRAIN)]:
            ref = collector["relocations"][index]["symbol"].removeprefix(".text.")
            records[dest] = extract(*units[ref])
        return records


UNWIND = 0x2DFB1E0
EXTENTS[UNWIND] = 209
ITEM = ("Result$LT$outcomes..Row$C$", 4, 0x230F410)
RELEASE = ("sdallocx", 9, 0x64DF4A0)
FIELDS[OUTPUT] = FIELDS[UNWIND] = [
    ("outcomes..Head$u20$as", 4, 0x2309B80), ITEM, RELEASE, ITEM,
    ("Executed$LT$core..result..Result$LT$", 4, 0x230D1E0), RELEASE, RESUME, CLEAN]
OUTCOMES = STREAM.parent / "RE-009-node115-abci-round-outcome-map/probe/outcomes.rs"


def drop_probe():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Awarnings", "-Ccodegen-units=1", "-Clto=off", "--emit=obj", "--out-dir", tmp,
                        OUTCOMES], check=True)
        obj = d.Object((Path(tmp) / "outcomes.o").read_bytes())
        fn, = [f for f in obj.functions if "Vec$LT$outcomes..Executed$LT$core..result" in f[0]]
        return extract(obj, *fn)


def verify_body(node, va, record, count):
    code = bytes.fromhex(record["body"])
    target = native(node, va)
    stream.START, stream.END = va, va + len(target)
    stream.FIELDS = FIELDS[va]
    metric = stream.compare(code, record, target)
    frame = stream.metadata(node, record)
    destinations = [f[2] for f in FIELDS[va]]
    # Recheck placement independently for every single-field mutation.
    for offset in [0] + [r["offset"] for r in record["relocations"]]:
        bad = bytearray(target)
        bad[offset] ^= 1
        try:
            stream.compare(code, record, bytes(bad))
        except ValueError as exc:
            require(str(exc) == "placed text", str(exc))
        else:
            raise ValueError("placement corruption accepted")
    print(f"{va:#x} {metric['raw_equal_bytes']}/{len(target)} raw, "
          f"{metric['equal_non_relocation_bytes']}/{metric['non_relocation_bytes']} outside RELA, "
          f"{len(destinations)} placed, FDE {frame['frame_address']}, {len(record['lsda'])//2} B LSDA")
    return dict(start=va, end=va + len(code), source_length=len(code), source_offset=0 if va == COLLECT else None,
                source_body_sha256=d.digest(code), target_body_sha256=d.digest(target),
                file_offset=node.offset(va), units=count, comparison=metric,
                destinations=destinations, frame=frame, **record)


# The input setup, return and unwind sequences are straight-line witnesses,
# not an assertion that arbitrary calls in the parent preserve all memory.
SITES = {
    0x2D23627: ["mov qword ptr [rsp + 0x260], rdi"],
    0x2D237AD: ["lea rsi, [rbx + 0x40c0]", "mov eax, dword ptr [rbx + 0x68]",
                "mov dword ptr [rsp + 0x1a8], eax", "mov rax, qword ptr [rbx + 0x60]",
                "mov qword ptr [rsp + 0x1a0], rax", "lea rdi, [rsp + 0x30]",
                "lea rdx, [rsp + 0x1a0]", "call qword ptr [rip + 0x37c1723]",
                "mov rax, qword ptr [rsp + 0x30]", "mov rcx, qword ptr [rsp + 0x38]",
                "imul rdx, qword ptr [rsp + 0x40], 0x148", "add rdx, rcx",
                "mov qword ptr [rsp + 0x30], rcx", "mov qword ptr [rsp + 0x38], rcx",
                "mov qword ptr [rsp + 0x40], rax", "mov qword ptr [rsp + 0x48], rdx",
                "mov qword ptr [rsp + 0x50], rbx", "lea rdi, [rsp + 0x2a8]",
                "lea rsi, [rsp + 0x30]", "call 0x231bf90"],
    0x2D24F11: ["mov rcx, qword ptr [rsp + 0x2b8]", "mov rax, qword ptr [rsp + 0x260]",
                "mov qword ptr [rax + 0x10], rcx", "movups xmm0, xmmword ptr [rsp + 0x2a8]",
                "movups xmmword ptr [rax], xmm0"],
    0x2D255D1: ["lea rdi, [rsp + 0x2a8]", "call 0x2dfb1e0"],
}


def caller(blob):
    instructions = d.decode(blob, 0x2D23610)
    rows = []
    for pc, sequence in SITES.items():
        for expected in sequence:
            ins = instructions[pc]
            require(f"{ins.mnemonic} {ins.op_str}" == expected, "caller binding")
            rows.append([hex(pc), ins.bytes.hex(), expected])
            pc += ins.size
    return rows


def controls(node):
    parent = native(node, 0x2D23610)
    rows = caller(parent)
    for pc in [0x2D237E7, 0x2D23819, 0x2D24F21, 0x2D255D9]:
        bad = bytearray(parent)
        ins = d.decode(parent, 0x2D23610)[pc]
        bad[pc + ins.size - 1 - 0x2D23610] ^= 1
        try:
            caller(bytes(bad))
        except ValueError as exc:
            require(str(exc) == "caller binding", str(exc))
        else:
            raise ValueError("caller mutation accepted")
    return dict(sha256=d.digest(parent), sites=rows)


def census(node, record):
    code = bytes.fromhex(record["body"])
    mask = {p for r in record["relocations"] for p in range(r["offset"], r["offset"] + 4)}
    eligible, matches = 0, []
    for start, end in node.fde_ends.items():
        if end - start != len(code):
            continue
        eligible += 1
        offset = node.offset(start)
        buf = node.blob[offset:offset+len(code)]
        if all(a == b or i in mask for i, (a, b) in enumerate(zip(code, buf, strict=True))):
            matches.append(hex(start))
    print("Collector census", eligible, "same-size FDE starts, matches", matches)
    return dict(eligible=eligible, matches=matches)


def capacities(node):
    seq = d.decode(native(node, COLLECT), COLLECT)
    def immediate(pc, op):
        ins = seq[pc]
        require(ins.mnemonic == op, "capacity opcode")
        return int(ins.op_str.split(", ")[-1], 0)
    scale = immediate(0x231BFAD, "movabs")
    inverse = immediate(0x231BFF1, "movabs")
    shift = immediate(0x231BFA9, "shr")
    require(immediate(0x231BFC8, "jbe") == 0x231BFD4 and
            immediate(0x231BFDA, "je") == 0x231C001 and
            immediate(0x231C001, "mov") == 8 and
            immediate(0x231BFEB, "je") == 0x231C07E and
            immediate(0x231C07E, "mov") == 8, "error and empty arms")

    # For a well-formed 328-byte iterator, delta/8 is count * 41.
    mask = (1 << 64) - 1
    limit = (mask >> 1) // 360
    threshold = immediate(0x231BFBB, "movabs")
    require(threshold == limit * 328, "overflow boundary")
    rows = []
    for n in [0, 1, 2, 41, limit - 1, limit, limit + 1, (mask >> 1) // 328]:
        span = 328 * n
        shifted = span >> shift
        size = shifted * scale & mask
        count = shifted * inverse & mask
        require(count == n and size == n * 360 and (span > threshold) == (size > mask >> 1),
                "capacity")
        rows.append([n, span, size, span > threshold])
    return rows


def main(write):
    node = d.read_target(d.NODE.read_bytes())
    print("RE-009 #3923", d.SHA)
    require(all(node.relative()[k] == v for k, v in SLOTS.items()), "GOT")
    stream.SLOTS = SLOTS
    args = dependencies()
    print("rustc +1.95.0", *FLAGS, "-Ccodegen-units={5,16} main.rs")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
    profiles = {}
    for count in [5, 16]:
        profiles[count] = build(args, count)
        require(profiles[count] == build(args, count), "stream drift")
    drop = drop_probe()
    require(drop == drop_probe(), "drop drift")
    records, misses = [], []
    for count, va in [(5, COLLECT), (5, DRAIN), (16, FOLD), (1, OUTPUT), (1, UNWIND)]:
        rec = drop if count == 1 else profiles[count][va]
        records.append(verify_body(node, va, rec, count))
    for count, va, length in [(5, FOLD, 1439), (16, COLLECT, 285), (5, OUTPUT, 194), (16, OUTPUT, 194)]:
        rec = profiles[count][va]
        raw = bytes.fromhex(rec["body"])
        require(len(raw) == length != EXTENTS[va], "extent control")
        print("extent mismatch", count, hex(va), length, "vs", EXTENTS[va])
        misses.append(dict(start=va, units=count, symbol=rec["symbol"], length=length, sha256=d.digest(raw)))
    data = dict(target_sha256=d.SHA, records=records, controls=misses, parent=controls(node),
                census=census(node, records[0]), capacities=capacities(node), compiler=compiler, capstone=d.capstone.__version__,
                stream_sources=stream.sources(), pending_source=d.digest(source().encode()),
                drop_sources={p.name: d.digest(p.read_bytes()) for p in [OUTCOMES, OUTCOMES.with_name("alloc.rs")]})
    for file, blob in [("compiled.json", (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()),
                       ("body.bin", bytes.fromhex(records[0]["body"]))]:
        if write:
            (HERE / file).write_bytes(blob)
        require((HERE / file).read_bytes() == blob, file)
    print("Two builds per profile agree. Rejected opcode and every placement mutation, four caller changes.")
    print("Capacity boundary PASS", data["capacities"][5:7])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)

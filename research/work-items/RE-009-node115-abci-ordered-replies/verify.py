"""RE-009 #3923. Verify the full node #115 ordered ABCI reply collector."""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as U
from byte_progress import compare, require

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"
PACKET = str(HERE.relative_to(ROOT))
SHARD = ROOT / "research/byte-windows/abci-ordered-replies.json"
RUST = ["rustc", "+1.95.0", "--edition=2024"]
VA, END = 0x5B785D0, 0x5B78E3C
CALLS = {0x5A05591: (0x5A04E40, 0x5A065F8), 0x5A06D9B: (0x5A06600, 0x5A07EB6)}
# Each binding fixes the ET_REL kind, symbol family and exact field positions.
BINDINGS = {
    0x51E62A0: (4, "10dying_next", [0x8F, 0x126, 0x147, 0x4CE, 0x693, 0x70A]),
    0x5B232A0: (4, "5reply7Outcome", [0x174, 0x6D4]),
    0x64DF4A0: (9, "sdallocx", [0x19F, 0x1F4, 0x67F, 0x6FF, 0x794, 0x7C8]),
    0x5859480: (4, "8VecDeque", [0x1D3, 0x65B]),
    0x64DF498: (9, "12handle_error", [0x326]),
    0x64DF480: (9, "malloc", [0x341]),
    0x5963A10: (4, "21do_reserve_and_handle", [0x63C]),
    0x64BC368: (2, "rel.ro.", [0x74C, 0x75B]),
    0x64DF520: (9, "24panic_const_add_overflow", [0x752, 0x761]),
    0x5B14E00: (4, "3vec3Vec", [0x7A1, 0x7F4, 0x837]),
    0x63F0A50: (4, "_Unwind_Resume", [0x7A9, 0x7D0, 0x7FC, 0x83F, 0x862]),
    0x5B13CB0: (4, "13drop_in_placeTy", [0x7DD, 0x820]),
    0x5B11F60: (4, "13drop_in_placeNtNt", [0x80C, 0x852]),
    0x5B1B650: (4, "9Enumerate", [0x82A, 0x85A]),
    0x64DF4C0: (9, "16panic_in_cleanup", [0x845, 0x868]),
}
GOT = {
    0x64DF480: 0x6355830, 0x64DF498: 0x141E264, 0x64DF4A0: 0x635DE30,
    0x64DF4C0: 0x1680CAB, 0x64DF520: 0x1681DA0, 0x64BC368: 0x4354FC,
}
EXTERNAL = [
    "src/node115-base/src/l1_map.rs",
    "research/work-items/RE-009-node115-abci-batch-fold/probe/up.rs",
    "research/work-items/RE-009-node115-abci-round-outcome-map/probe/alloc.rs",
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(dest, source=None, checked=True):
    dest.mkdir(parents=True, exist_ok=True)
    root = subprocess.check_output([*RUST[:2], "--print", "sysroot"], text=True).strip()
    remap = f"--remap-path-prefix={root}/lib/rustlib/src/rust=/rustc/{COMMIT}"
    cmd = [*RUST, "-O", "-Csymbol-mangling-version=v0", "--crate-name=ordered",
           "--crate-type=cdylib", remap, "-Ccodegen-units=16",
           "-Coverflow-checks=" + ("yes" if checked else "no"),
           "-Clto=thin", "--emit=obj", "--out-dir", dest,
           source or f"{PACKET}/probe.rs"]
    subprocess.run(cmd, cwd=ROOT, check=True)
    return [U.Object(p.read_bytes()) for p in sorted(dest.glob("ordered.ordered.*.rcgu.o"))]


def functions(objects):
    for obj in objects:
        for names, sec, pos, size in obj.functions():
            for name in names:
                yield name, obj, sec, pos, size


def entry(objects):
    found = [row for row in functions(objects) if all(token in row[0] for token in
             ("5alloc3vec", "SpecFromIter", "7Ordered", "9from_iter"))]
    require(len(found) == 1, "ambiguous collector")
    symbol, obj, section, pos, size = found[0]
    require("9Enumerate" in symbol and "6Bundle" in symbol, "different adapter")
    require(pos == 0 and len(obj.section(section)) == size == END - VA, "extent")
    return symbol, obj, section


def destination(text, va, off):
    return va + off + 4 + struct.unpack_from("<i", text, off)[0]


def unwind(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def callers(image):
    text = image.secs[".text"]
    body = image.body(text["address"], text["size"])
    starts = sorted(image.fdes)
    result = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for opcode in (b"\xe8", b"\xe9"):
        pos = body.find(opcode)
        while 0 <= pos <= len(body) - 5:
            va = text["address"] + pos
            if destination(body, text["address"], pos + 1) == VA:
                start = starts[bisect.bisect_right(starts, va) - 1]
                end = image.fdes[start]["end"]
                ins = md.disasm_lite(image.body(start, end - start), start)
                if any(p == va and name in ("call", "jmp") and n == 5 for p, n, name, _ in ins):
                    require(opcode == b"\xe8", "unexpected tail jump")
                    result[va] = start, end
            pos = body.find(opcode, pos + 1)
    require(result == CALLS, "changed decoded xrefs")
    return {hex(k): [hex(v[0]), hex(v[1])] for k, v in result.items()}


def fields(obj, sec):
    rel = obj.relocations(sec)
    body = obj.section(sec)
    records = []
    for addr, (kind, family, offsets) in BINDINGS.items():
        require(len({rel[p][1] for p in offsets}) == 1, "inconsistent referenced symbol")
        for off in offsets:
            k, j, add = rel[off]
            name = obj.symbol(j)
            require((k, add) == (kind, -4) and family in name, f"bad relocation at {off:#x}")
            require(body[off:off + 4] == bytes(4), "nonzero ET_REL placeholder")
            if addr in (0x5B13CB0, 0x5B11F60, 0x5B14E00):
                require("6Bundle" in name and "drop_in_place" in name, "wrong drop type")
            if addr in (0x64DF480, 0x64DF4A0):
                require(name == family, "allocator symbol")
            records.append(dict(offset=off, width=4, kind=k, addend=add, symbol=name,
                                destination=addr))
    require(set(rel) == {row["offset"] for row in records} and len(rel) == len(records) == 39,
            "unexpected fields")
    return sorted(records, key=lambda r: r["offset"])


def match(source, target, va, fields):
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "instruction mismatch")
    for field in fields:
        off = field["offset"]
        require(destination(target, va, off) == field["destination"], f"target at +{off:#x}")
    return result


def bytes_at(image, section, va, size):
    at = image._offset(section, va)
    require(image._offset(section, va + size - 1) == at + size - 1, "bad range")
    return image.data[at:at + size]


def plt(image):
    stub = bytes_at(image, ".plt", 0x63F0A50, 16)
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63F0A50, 2) == 0x64EE178,
            "unwind PLT jump")
    names = [name for name, _, _ in image._symtab(".dynsym", ".dynstr")]
    table = image.secs[".rela.plt"]
    data = image.data[table["offset"]:table["offset"] + table["size"]]
    (info, add), = [(info, add) for a, info, add in struct.iter_unpack("<QQq", data)
                    if a == 0x64EE178]
    require((info & 0xFFFFFFFF, names[info >> 32], add) == (7, "_Unwind_Resume", 0),
            "unwind jump slot")
    return dict(stub=stub.hex(), slot=0x64EE178, symbol="_Unwind_Resume")


def controls(source, target, va, fields, compiled, linked):
    for i in range(len(target)):
        damaged = bytearray(target)
        damaged[i] ^= 1
        try:
            match(source, damaged, va, fields)
        except ValueError:
            continue
        raise ValueError(f"unchecked byte {va + i:#x}")
    for key in ("cfa", "lsda", "cie"):
        for i in range(len(linked[key])):
            changed = bytearray(linked[key])
            changed[i] ^= 1
            require(U.cause(compiled, {**linked, key: bytes(changed)}) != "equal", f"unchecked {key}")
    return len(target), sum(len(linked[key]) for key in ("cfa", "lsda", "cie"))


def location(image, obj, sec):
    """Both checked increments use one compiler panic location."""
    k, j, add = obj.relocations(sec)[0x74C]
    _, _, section, offset, _ = obj.syms[j]
    raw = obj.section(section)
    require((k, add, offset) == (2, -4, 0), "bad location reference")
    require(raw == bytes_at(image, ".data.rel.ro", 0x64BC368, 24), "location layout")
    (at, (kind, path, delta)), = obj.relocations(section).items()
    _, _, section, pos, _ = obj.syms[path]
    require((at, kind) == (0, 1), "path pointer")
    expected = f"/rustc/{COMMIT}/library/core/src/iter/adapters/enumerate.rs".encode()
    require(obj.section(section)[pos + delta:pos + delta + len(expected)] ==
            bytes_at(image, ".rodata", 0x4354FC, len(expected)) == expected, "source path")
    require(struct.unpack_from("<QII", raw, 8) == (len(expected), 82, 9), "line and column")
    return dict(raw=raw.hex(), path=expected.decode(), line=82, column=9, va=0x64BC368)


def helper(image, objects, address, symbol):
    (_, obj, sec, pos, size), = [row for row in functions(objects) if row[0] == symbol]
    require(pos == 0 and len(obj.section(sec)) == size, "helper extent")
    source, spans = obj.body(sec, 0, size)
    frame = image.frame(address)
    target = image.body(address, frame["range"])
    same = U.same_code(source, spans, target) and obj.relaxed(sec, 0, source, target)
    cause = U.cause(obj.frame(sec, 0), frame)
    if address == 0x51E62A0:
        # Retain this probe's different tree code, and independently verify the
        # existing same-family, fully linked wave20 body at this destination.
        packet = ROOT / "research/work-items/RE-002-node115-wave20-mono-link"
        prior = (packet / "linked-code.bin").read_bytes()[320738:320738 + 938]
        require(sha(prior) == "d6a98e9752c05a6740e4469fe5bec94a54381c1255d449e66d474a2149854b71"
                and prior == target, "wave20 tree helper")
        require(not same and cause == "cfa-program" and size == 938, "tree helper changed")
    else:
        require(same and cause in ("equal", "padding"), f"helper at {address:#x}")
    return dict(start=address, source_size=size, target_size=len(target),
                source_sha256=sha(source), target_sha256=sha(target),
                same_except_own_relocations=same, unwind=cause)


def collect(image, objects):
    symbol, obj, sec = entry(objects)
    source, spans = obj.body(sec, 0, END - VA)
    target = image.body(VA, END - VA)
    require(image.fdes[VA]["end"] == END and U.same_code(source, spans, target), "code")
    compiled, linked = obj.frame(sec, 0), image.frame(VA)
    require(U.cause(compiled, linked) == "equal" and len(compiled["sites"]) == 16, "unwind")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = list(md.disasm_lite(target, VA))
    require(len(decoded) == 443 and sum(ins[1] for ins in decoded) == len(target), "decode")
    calls = [p + n - VA - 4 for p, n, op, _ in decoded if op == "call"]
    refs = fields(obj, sec)
    require(calls == [r["offset"] for r in refs if r["kind"] != 2], "call fields")
    comparison = match(source, target, VA, refs)
    for slot, address in GOT.items():
        require(image.slots[slot] == hex(address), f"slot {slot:#x}")
    direct = {r["destination"]: r["symbol"] for r in refs if r["kind"] == 4}
    helpers = [helper(image, objects, addr, name) for addr, name in sorted(direct.items())
               if addr != 0x63F0A50]
    require(len(helpers) == 8, "expected eight local helpers")
    n, m = controls(source, target, VA, refs, compiled, linked)
    records = dict(target_sha256=PIN, start=VA, end=END, symbol=symbol,
                   source_body_sha256=sha(source), target_body_sha256=sha(target),
                   instructions=len(decoded), calls=len(calls), comparison=comparison,
                   relocations=refs, slots={hex(k): hex(v) for k, v in GOT.items()},
                   resume=plt(image), location=location(image, obj, sec), helpers=helpers,
                   source_frame=unwind(compiled), target_frame=unwind(linked),
                   code_mutants=n, unwind_mutants=m)
    return source, records


def shard(records):
    evidence = f"{PACKET}/records.json"
    window = dict(
        id="node115-abci-ordered-replies-5b785d0", target="node115", component="abci",
        dependency="rust-alloc", label="ABCI ordered reply groups via Vec::from_iter",
        start=VA, end=END, target_body_sha256=records["target_body_sha256"],
        source=dict(path=f"{PACKET}/collector.bin", encoding="binary", offset=0,
                    length=END - VA, body_sha256=records["source_body_sha256"]),
        source_kind="Rust 1.95.0 alloc specialization on the independent ordered reply layout",
        boundary_basis="Whole #115 FDE and ThinLTO STT_FUNC, matching CFI and LSDA, two ABCI callers",
        evidence=evidence, relocations=dict(path=evidence, pointer=["relocations"]))
    return dict(schema_version=1, windows=[window])


def encoded(value):
    return (json.dumps(value, indent=1) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="save records and shard")
    args = parser.parse_args()
    require(U.SHA256 == PIN, "target changed")
    version = subprocess.check_output([*RUST[:2], "-vV"], text=True)
    require(f"commit-hash: {COMMIT}" in version and "host: x86_64-unknown-linux-gnu" in version,
            "rustc 1.95.0 x86-64 Linux required")
    image = U.load_target()
    print("target", PIN, flush=True)
    print("python", sys.version.split()[0], "capstone", capstone.__version__, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        work = Path(temp)
        binary, records = collect(image, build(work / "a"))
        require((binary, records) == collect(image, build(work / "b")), "two builds disagree")
        print("two builds agree", sha(binary), flush=True)
        test = work / "tests"
        subprocess.run([*RUST, "--test", f"{PACKET}/probe.rs", "-o", test], cwd=ROOT, check=True)
        subprocess.run([test, "--test-threads=1"], check=True)
        unchecked = build(work / "unchecked", checked=False)
        variants = [size for name, _, _, _, size in functions(unchecked)
                    if "SpecFromIter" in name and "7Ordered" in name]
        require(variants and END - VA not in variants, "unchecked increment matched")
    records["unchecked_overflow_control_sizes"] = variants
    records["inputs"] = {p: sha((ROOT / p).read_bytes()) for p in EXTERNAL}
    records["callers"] = callers(image)
    result = records["comparison"]
    print(f"0x{VA:x} raw {result['raw_equal_bytes']}/{END - VA}, "
          f"qualified {result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']}, "
          "39 destinations, 37 calls, 2 panic Locations, unwind equal")
    print("local helper bodies agree outside own fields", sum(
        r["same_except_own_relocations"] for r in records["helpers"]), "/ 8")
    print("different local dying_next at 0x51e62a0, existing linked tree helper equal")
    print("rejected", records["code_mutants"], "code and", records["unwind_mutants"],
          "unwind changes, unchecked control sizes", variants)
    for dest, data in ((HERE / "collector.bin", binary), (HERE / "records.json", encoded(records)),
                       (SHARD, encoded(shard(records)))):
        if args.write:
            dest.write_bytes(data)
        require(dest.read_bytes() == data, f"drift in {dest.name}")
        print(sha(data), dest.name)


if __name__ == "__main__":
    main()

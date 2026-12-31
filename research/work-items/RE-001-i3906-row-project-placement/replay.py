"""Compile the row probe and follow the caller's two unwind routes."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-001-i3906-btree-key-collector/row-project-44dcd90")
VA, PARENT, SLICE = 0x44dcd90, 0x37131a0, 0x36d87a0
CALLS = ((119, "scan", 0x3c6dc40, 389), (294, "gather", 0x3dbd970, 258),
         (354, "collect", 0x457c740, 472), (425, "reduce", 0x451f270, 307))
RAW = "69ca3dd68e7002c5b7d804163c9dbe1023a74aee1572ccaf4613bf42aecc19f3"
SOURCE = "49616df07570697c802204ab74c0f24d1249ef977a37e02c7e2399a842864ac0"
FLAGS = ("rustc +1.95.0 --edition=2021 --crate-type cdylib --emit=obj "
         "--target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=1 -Clto=thin -Cllvm-args=-inline-threshold=100 "
         "-Csave-temps row.rs").split()


def digest(data):
    return sha256(data).hexdigest()


def build(source):
    with TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "row.rs").write_bytes(source)
        subprocess.run(FLAGS, cwd=root, check=True)
        obj, = root.glob("row.row.*.rcgu.o")
        return obj.read_bytes()


def extract(data):
    obj = Object(data)
    syms = {name: (sec, off, n) for names, sec, off, n in obj.functions() for name in names}
    sec, off, size = syms["project"]
    raw, fields = obj.body(sec, off, size)
    require((off, size) == (0, 481) and fields == tuple((pos, 4) for pos, *_ in CALLS),
            "symbol or field span")
    rel = []
    for pos, (kind, sym, addend) in sorted(obj.relocations(sec).items()):
        symbol = obj.symbol(sym)
        require(symbol in syms, "undefined local call")
        rel.append(dict(offset=pos, kind=kind, width=4, addend=addend, symbol=symbol))
    return raw, rel, obj.frame(sec, off)


def place(raw, rel, calls=CALLS):
    linked = bytearray(raw)
    for (pos, role, target, _), field in zip(calls, rel, strict=True):
        require((pos, 4, 4, -4) == tuple(field[k] for k in ("offset", "kind", "width", "addend")),
                "relocation")
        require(field["symbol"].startswith(f"_ZN3row{len(role)}{role}17h"), "callee")
        require(raw[pos-1:pos+4] == bytes.fromhex("e800000000"), "call template")
        struct.pack_into("<i", linked, pos, target + field["addend"] - (VA + pos))
    return bytes(linked)


def frame_check(source, target):
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(source[key] == target[key], key)
    require(target["lsda"] is None and target["range"] == 481, "callback frame")


def decode(image, start, length):
    require(image.fdes[start]["end"] == start + length, "FDE extent")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(decoder.disasm(image.body(start, length), start))
    require(sum(i.size for i in ops) == length, "complete decode")
    return {i.address: i for i in ops}


def context(image, sites):
    lane = decode(image, VA, 481)
    require([(i.address, i.op_str) for i in lane.values() if i.mnemonic == "call"] ==
            [(VA+pos-1, hex(dest)) for pos, _, dest, _ in CALLS], "four calls")
    for _, _, dest, length in CALLS:
        require(image.fdes[dest]["end"] == dest + length, "child extent")

    caller = decode(image, PARENT, 344)
    cleanup = decode(image, SLICE, 116)
    require(sites == [(105, 11, 280, 0), (253, 25, 304, 0), (283, 13, 298, 1),
                      (312, 18, 338, 1), (330, 14, 0, 0)], "caller LSDA")
    require(image.frame(SLICE)["sites"] == [(45, 5, 67, 0), (85, 12, 110, 1),
                                          (97, 19, 0, 0)], "slice LSDA")
    for pc, expected in (
        (0x37131e8, "mov r14, qword ptr [r12 + 0x10]"),
        (0x37131ed, "lea rax, [r14 + r14*4]"),
        (0x37131f6, "lea r15, [rcx + rax*8]"),
        (0x371320f, "call 0x44dcd90"),
        (0x3713214, "cmp byte ptr [rsp + 0x40], 2"),
        (0x371323c, "cmp r14, rbx"), (0x371323f, "jae 0x371329d"),
        (0x3713259, "movups xmmword ptr [r15], xmm0"), (0x371325d, "inc r14"),
        (0x37132b8, "mov r15, rax"), (0x37132bb, "mov rdi, qword ptr [rsp + 8]"),
        (0x37132c0, "mov rsi, r14"), (0x37132c3, "call 0x36d87a0"),
        (0x37132c8, "jmp 0x37132ea"), (0x37132d0, "mov r15, rax"),
        (0x37132d3, "lea rdi, [rsp + 0x70]"), (0x37132d8, "call 0x392ffe0"),
        (0x37132e2, "mov rsi, r14"), (0x37132e5, "call 0x36d87a0"),
        (0x37132ea, "mov rdi, r15"), (0x37132ed, "call 0x63f0a50"),
        (0x36d87ab, "add rdi, 0x10"), (0x36d87c6, "lea r14, [rdi + 0x28]"),
        (0x36d87cd, "call 0x392ffe0"), (0x36d87f5, "lea r12, [r14 + 0x28]"),
        (0x36d87fc, "call 0x392ffe0")):
        i = (caller if pc >= PARENT else cleanup)[pc]
        require(i.mnemonic + " " + i.op_str == expected, hex(pc))
    for pc in (0x37132ca, 0x37132f2):
        i = caller[pc]
        slot = pc + i.size + int.from_bytes(i.bytes[2:], "little", signed=True)
        require(i.bytes[:2] == b"\xff\x15" and slot == 0x64df4c0 and
                image.slots.get(slot) == "0x1680cab", "cleanup slot")


def inspect(image, raw, rel, frame):
    frame_check(frame, image.frame(VA))
    context(image, image.frame(PARENT)["sites"])
    target = image.body(VA, 481)
    stats = compare(raw, target, rel)
    require(digest(raw) == RAW and raw == (OLD / "body.bin").read_bytes(), "archive")
    require(stats["raw_equal_bytes"] == 467 and stats["equal_non_relocation_bytes"] == 465,
            "original metrics")
    linked = place(raw, rel)
    require(linked == target, "exact body")
    return linked


def main():
    src = (OLD / "row.rs").read_bytes()
    require(digest(src) == SOURCE, "Rust probe")
    image = load_target()
    positive = build(src)
    require(positive == build(src), "repeat build")
    raw, rel, frame = extract(positive)
    linked = inspect(image, raw, rel, frame)
    wrong, wr, _ = extract(build(src.replace(b"other: [u64; 3]", b"other: [u64; 4]")))
    require(compare(wrong, linked, wr)["non_relocation_difference_offsets"] == [46], "offset")
    swaps = 0
    for first in range(4):
        for second in range(first+1, 4):
            targets = [r[2] for r in CALLS]
            targets[first], targets[second] = targets[second], targets[first]
            changed = [(a, b, dest, n) for (a, b, _, n), dest in zip(CALLS, targets)]
            require(place(raw, rel, changed) != image.body(VA, 481), "swapped binding")
            swaps += 1
    doc = dict(target_sha256=SHA256, source_sha256=SOURCE, compiler=FLAGS,
               start=VA, end=VA+481, raw_sha256=RAW, placed_sha256=digest(linked),
               target_body_sha256=digest(image.body(VA, 481)),
               field_bindings=[dict(**field, destination=call[2]) for field, call in zip(rel, CALLS)],
               frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()},
               caller_sites=image.frame(PARENT)["sites"], slice_sites=image.frame(SLICE)["sites"])
    print(SHA256, "0x44dcd90", digest(linked), flush=True)
    print("raw 467/481 fixed 465/465 placed 481/481", flush=True)
    for (pos, role, dest, _), field in zip(CALLS, rel):
        print(hex(VA + pos - 1), role, hex(dest), linked[pos-1:pos+4].hex(), field["symbol"], flush=True)
    print("CIE and CFA match, no callback LSDA", flush=True)
    print("caller", hex(PARENT), image.frame(PARENT)["sites"], flush=True)
    print("slice", hex(SLICE), image.frame(SLICE)["sites"], flush=True)
    print("rejected mode at 232 and", swaps, "callee permutations", flush=True)
    for path, data in (("placed.bin", linked), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / path).write_bytes(data)
        require((HERE / path).read_bytes() == data, path)


if __name__ == "__main__":
    main()

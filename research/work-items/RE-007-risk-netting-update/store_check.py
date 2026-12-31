"""Netting writeback and direct Rust call to the separately compared transition."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from compare import P, A, instructions, elf, frame, need, uw
from check import read_build

START = 0x42040f0
BUILD = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes", str(P / "store.rs")]
# Target instruction, VA of callee / data / GOT, object symbol, object relocation kind.
SITES = [
    (0x4204121, 0x3cd25c0, "L1Map", 4),
    (0x4204175, 0x420adb0, "perp_default_leverage", 4),
    (0x4204226, 0x3708e80, "insert_entry", 4),
    (0x420430d, 0x4546900, "insert_mut", 4),
    (0x42043b1, A, "6update6update", 4),
    (0x420442c, 0x4206f70, "resize", 9),
    (0x4204469, 0x44831a0, "publish", 9),
    (0x420448f, 0x7c624d, ".rodata", 2),
    (0x4204496, 0x647dc88, ".data.rel.ro", 2),
    (0x42044a2, 0x64df770, "expect_failed", 9),
    (0x42044b2, 0x64768a8, ".data.rel.ro", 2),
    (0x42044b9, 0x64df830, "unwrap_failed", 9),
    (0x42044bf, 0x6483eb0, ".data.rel.ro", 2),
    (0x42044c6, 0x64df830, "unwrap_failed", 9),
]


def validate(raw):
    ins = {i.address: i for i in instructions(raw, START)}
    need({i.address for i in ins.values() if i.mnemonic == "call" or "rip" in i.op_str} ==
         {p for p, *_ in SITES}, "reference coverage")
    for pc, dest, _, _ in SITES:
        i = ins[pc]
        need(pc + i.size + struct.unpack("<i", i.bytes[-4:])[0] == dest, "reference")
    for pc, op, arg in [
        (0x42043b6, "cmp", "dword ptr [rsp + 0x58], 2"), (0x42043bb, "je", "0x42044bf"),
        (0x4204403, "movups", "xmmword ptr [r15], xmm0"), (0x4204407, "mov", "qword ptr [r14], rax"),
        (0x4204438, "je", "0x420446e"), (0x4204452, "je", "0x4204459"), (0x4204457, "je", "0x420446e")
    ]:
        need((ins[pc].mnemonic, ins[pc].op_str) == (op, arg), "branch / store")
    return ins


def target(t):
    raw = t.read(START, t.fde_extent(START))
    ins = validate(raw)
    caller = t.read(0x4472010, t.fde_extent(0x4472010))
    i, = [i for i in instructions(caller, 0x4472010) if i.address == 0x447255b]
    need(len(caller) == 2946 and i.mnemonic == "call" and i.operands[0].imm == START, "caller")
    print("caller", hex(i.address), i.bytes.hex(), "target", hex(START), len(raw), len(ins))
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in [(0x64df770, 0x1680bd0), (0x64df830, 0x1680c10)]:
        need(dyn[slot] == dest, "RELATIVE")
        print("RELATIVE", hex(slot), hex(dest))
    need(elf.rodata(t, 0x7c624d, 20) == b"Out of bounds access", "bounds message")
    for a, filename, ln, column in [(0x647dc88, "base/src/l1_map/entry.rs", 64, 17),
                                    (0x64768a8, "l1/src/perp_meta.rs", 163, 38),
                                    (0x6483eb0, "l1/src/clearinghouse/clearinghouse.rs", 1537, 109)]:
        n, line, col = struct.unpack("<QII", elf.rodata(t, a+8, 16))
        need((elf.rodata(t, dyn[a], n).decode(), line, col) == (filename, ln, column), "Location")
        print("target Location", hex(a), filename, ln, column)
    for a in [pc + ins[pc].size - 4 for pc, *_ in SITES] + [0x42043ba, 0x4204452, 0x4204457]:
        edited = bytearray(raw)
        edited[a-START] ^= 1
        try:
            validate(edited)
        except ValueError:
            continue
        raise ValueError("accepted edit")
    print("17 displacement, tag and branch edits rejected")
    return raw, ins


def compile_store(where):
    subprocess.run(BUILD + ["--crate-type=lib", "--emit=obj", "-Ccodegen-units=16", "--out-dir", where],
                   check=True)
    funcs = read_build(Path(where), "store")
    name, = [n for n in funcs if "5store17h" in n]
    b, r, path = funcs[name]
    ins = instructions(b, 0)
    fields = {i.address+i.size-4: i for i in ins if i.mnemonic == "call" or "rip" in i.op_str}
    need(len(fields) == len(r), "object operands")
    helpers = {}
    with path.open("rb") as f:
        e = ELFFile(f)
        for x, (pc, dest, needle, kind) in zip(r, SITES, strict=True):
            i = fields[x["offset"]]
            sym = x["symbol"]
            need(needle in sym and x["kind"] == kind and x["width"] == 4 and x["addend"] == -4 and
                 i.bytes[-4:] == bytes(4) and i.mnemonic == ("lea" if kind == 2 else "call"), "field")
            x.update(source_pc=i.address, target_pc=pc, destination=dest)
            if kind == 4:
                helpers[dest] = funcs[sym.removeprefix(".text.")][:2]
            if kind == 2:
                data = e.get_section_by_name(sym).data()
                if pc == 0x420448f:
                    need(data == b"Out of bounds access", "object message")
                else:
                    x["location"] = list(struct.unpack("<II", data[16:]))
    return name, b, r, frame(path, name), helpers


def compare_store(write):
    t = elf.Target()
    print("RE-007 #3916", elf.TARGET_SHA256)
    raw, ins = target(t)
    print("twice", *BUILD, "--crate-type=lib --emit=obj -Ccodegen-units=16 --out-dir <work directory>")
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        first = compile_store(a)
        need(first == compile_store(b), "rebuild")
    name, code, fields, f, helpers = first
    g = uw.load_target().frame(START)
    need(f["range"] == len(code) == 1042 and g["range"] == len(raw) == 988 and f["cie"] == g["cie"]
         and all(h[k] is None for h in (f, g) for k in ("lsda", "personality")), "frame")
    print("CIE", f["cie"].hex(), "CFA source/target", f["cfa"].hex(), g["cfa"].hex())
    print("object", len(instructions(code, 0)), code.hex())
    print("target", len(ins), raw.hex())
    for x in fields:
        x["target_hex"] = ins[x["target_pc"]].bytes.hex()
        print(hex(x["target_pc"]), hex(x["destination"]), x["offset"], x["symbol"], x.get("location", "-"))
    for va, (body, rel) in helpers.items():
        other = t.read(va, t.fde_extent(va))
        print("helper", hex(va), len(body), len(other), len(rel), elf.sha(body), elf.sha(other))
        if len(body) == len(other):
            result = elf.bp.compare(body, other, elf.strip(rel))
            need(result["relocation_qualified"], "helper")
            print(result)
    result = dict(target_sha256=elf.TARGET_SHA256, start=START, end=START+len(raw), symbol=name,
                  source_length=len(code), source_body_sha256=elf.sha(code), target_body_sha256=elf.sha(raw),
                  references=fields)
    path = P / "store.json"
    blob = P / "store.bin"
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if write:
        path.write_text(text)
        blob.write_bytes(code)
    need(path.read_text() == text and blob.read_bytes() == code, "store comparison drift")
    print("extent mismatch", len(code), "vs", len(raw), "no normalization")

"""Offline RE-002 replay from the repository root. Only the source probe runs."""
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
VENDOR = HERE.parent / "RE-002-node115-vendor-inventory"
NAME = "hashbrown-0.15.2"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "bf151400ff0baff5465007dd2f3e717f3fe502074ca563069ce3a6629d07b289"
START = 0x2a34bd0
MASK = (1 << 64) - 1
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
if not __debug__:
    raise SystemExit("Assertions required")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inventory(image, elf, source):
    inv = json.loads((VENDOR / "inventory.json").read_text(encoding="utf-8"))
    row, = [r for r in inv["vendored"] if r["directory"] == NAME]
    assert inv["target"]["sha256"] == NODE and row["source_files"] == ["src/raw/mod.rs"]
    facts = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text(encoding="utf-8"))
    fact, = [r for r in facts["facts"] if r["key"] == "crate.z_vendor_dir"
             and r["value"]["dir"] == NAME]
    suffix = f"z_vendor/{NAME}/src/raw/mod.rs".encode()
    path = inv["build_root"].encode() + b"/" + suffix
    assert image.count(suffix) == 1 and image.index(suffix) == int(fact["evidence"]["file_offset"], 16)
    ro = elf.get_section_by_name(".rodata")
    va = ro["sh_addr"] + ro.data().index(path)
    storage = elf.get_section_by_name(".data.rel.ro")
    dyn = elf.get_section_by_name(".rela.dyn")
    rel = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", dyn.data())}
    locations = {}
    for a, pair in rel.items():
        if pair == (8, va):
            off = a - storage["sh_addr"]
            assert 0 <= off <= storage["sh_size"] - 24
            length, line, col = struct.unpack_from("<QII", image, storage["sh_offset"] + off + 8)
            assert length == len(path) and 1 <= col <= len(source[line - 1])
            locations[a] = line, col
    prior = json.loads((VENDOR / "source-coordinate-results.json").read_text(encoding="utf-8"))
    check, = [r for r in prior["comparisons"] if r["recorded_directory"] == r["public_archive"] == NAME]
    assert len(set(locations.values())) == check["inside_line"] == check["coordinates"] == 26
    assert locations[0x64459e0] == (35, 40) and 'panic!("Hash table capacity overflow")' in source[34]
    print("path", hex(va), "records", len(locations), "unique", sorted(set(locations.values())))
    return rel


def frames():
    rows = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]
    return {int(a, 16): (int(e, 16), int(f, 16), int(c, 16))
            for a, e, _, _, f, c, *_ in map(str.split, rows)}


def static(image, elf, source):
    rel = inventory(image, elf, source)
    text = elf.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()
    fdes = frames()
    starts = sorted(fdes)

    def body(a):
        e, f, c = fdes[a]
        # Both selected CIEs encode initial location as pcrel sdata4.
        assert c in (0xca6ed8, 0x103d604)
        assert image[c + (16 if c == 0xca6ed8 else 24)] == 0x1b
        _, back, delta, size = struct.unpack_from("<IIiI", image, f)
        assert f + 4 - back == c and f + 8 + delta == a and a + size == e
        return code[a-base:e-base]

    target = body(START)
    assert len(target) == 324
    print("target", hex(START), len(target), sha(target))
    ins = {i.address: i for i in md.disasm(target, START)}
    assert sum(i.size for i in ins.values()) == len(target)
    seen, pending, refs = set(), [START], []
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp") and pc not in (0x2a34c90, 0x2a34d0e):
            pending.append(pc + i.size)
    assert seen == ins.keys()
    for pc, i in ins.items():
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        if any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
            refs.append(pc + i.size + i.disp)
    assert refs == [0x450150, 0x602cfe, 0x64459e0, 0x64df6b8, 0x64df480, 0x64df750, 0x64df490]
    assert image[refs[0]:refs[0]+16] == b"\xff"*16
    assert image[refs[1]:refs[1]+28] == b"Hash table capacity overflow"
    sym = elf.get_section_by_name(".dynsym")
    assert rel[refs[5]] == (10 << 32 | 6, 0) and sym.get_symbol(10).name == "memset"
    print("rip", *map(hex, refs), "memset dynsym 10")
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_text(encoding="utf-8"))["windows"]
    for slot, label in [(refs[3], "panic_fmt"), (refs[4], "_rjem_malloc"), (refs[6], "handle_alloc_error")]:
        kind, addr = rel[slot]
        row, = [w for w in windows if w["start"] == addr and label in w["label"]]
        assert kind == 8 and sha(code[addr-base:row["end"]-base]) == row["target_body_sha256"]
        print(hex(slot), hex(addr), row["id"], label)

    callers = set()
    for m in re.finditer(b"\xe8", code[:-4]):
        pc = base + m.start()
        if pc + 5 + struct.unpack_from("<i", code, m.start()+1)[0] != START:
            continue
        a = starts[bisect.bisect_right(starts, pc)-1]
        instructions = list(md.disasm(body(a), a))
        j, = [j for j, i in enumerate(instructions) if i.address == pc]
        call = instructions[j]
        assert call.mnemonic == "call" and call.operands[0].imm == START
        callers.add(a)
        print(f"caller {a:x}..{fdes[a][0]:x} {pc:x}", instructions[j-1].op_str)
        if pc == 0x2a8ce0b:
            for i in instructions:
                if 0x2a8ce00 <= i.address <= 0x2a8cea6:
                    print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
    assert len(callers) == 65 and 0x2a8ccc0 in callers
    return target, ins


def layout(n, ins):
    # Manual reduction of the logged instructions, using the actual immediates.
    imm = lambda pc: ins[pc].operands[-1].imm & MASK
    if not n:
        return 0, 0, 0
    limit = imm(0x2a34c01)
    if n < imm(0x2a34be0):
        buckets = (n & imm(0x2a34be6)) + imm(0x2a34be9)
    else:
        if n > limit + 2:
            return 0, 1, -1
        x = n << imm(0x2a34c14)
        hi = (x * imm(0x2a34c18)) >> 64
        adjusted = (((x-hi) >> 1) + hi) >> 2
        buckets = 1 << (adjusted - 1).bit_length()
        if buckets - 1 > limit:
            return 0, 1, -1
    mem = ins[0x2a34c50].operands[1].mem
    ctrl = (buckets * mem.scale + mem.disp) & imm(0x2a34c58)
    size = ctrl + buckets + ins[0x2a34c5c].disp
    if size > imm(0x2a34c69):
        return 0, 1, -1
    growth = buckets-1 if buckets < 9 else (buckets & ~7) - (buckets >> 3)
    return size, imm(0x2a34d06), growth if n <= 4096 else -1


def compare(lines, ins):
    for line in lines:
        n, *values = map(int, line.split())
        if tuple(values) != layout(n, ins):
            raise ValueError((n, values, layout(n, ins)))


def replay(tmp, target, ins):
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-Vv"], text=True).strip())
    flags = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]
    subprocess.run(rust + flags + ["--crate-type=rlib", "--crate-name=hashbrown", "--cfg",
                   'feature="inline-more"', "-Awarnings", NAME+"/src/lib.rs"], cwd=tmp, check=True)
    (tmp/"probe.rs").write_bytes((HERE/"probe.rs").read_bytes())
    build = rust + flags + ["--extern", "hashbrown=libhashbrown.rlib", "probe.rs"]
    subprocess.run(build + ["--crate-type=lib", "--emit=obj", "-Adead_code"], cwd=tmp, check=True)
    with (tmp/"probe.o").open("rb") as file:
        obj = ELFFile(file)
        raw = obj.get_section_by_name(".text.probe").data()
        print("object", len(raw), sha(raw), raw.hex())
        print("same-offset equal", sum(x == y for x, y in zip(target, raw)), "of", len(target))
        assert len(raw) == 341
        for r in obj.get_section_by_name(".rela.text.probe").iter_relocations():
            s = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
            print("rel", hex(r["r_offset"]), r["r_info_type"], r["r_addend"],
                  s.name or obj.get_section(s["st_shndx"]).name)
    subprocess.run(build + ["--cfg", "runtime_probe"], cwd=tmp, check=True)
    cases = set(range(33)) | {MASK, MASK//8, MASK//8+1}
    for i in range(1, 62):
        for threshold in (1 << i, 7 << i):
            cases.update([threshold-1, threshold, threshold+1])
    rows = subprocess.check_output([tmp/"probe", *map(str, sorted(cases))], text=True).splitlines()
    assert [int(r.split()[0]) for r in rows] == sorted(cases)
    compare(rows, ins)
    print("cases", len(rows), sha("\n".join(rows).encode()))
    for row in rows:
        if int(row.split()[0]) in (0, 1, 3, 4, 7, 8, 14, 15, 7 << 56, (7 << 56)+1, MASK):
            print(row)
    # Change the actual decoded scale from eight to four, bypassing digest checks.
    broken = bytearray(target)
    broken[0x2a34c53-START] ^= 0x40
    try:
        compare(rows, {i.address: i for i in md.disasm(broken, START)})
    except ValueError as exc:
        print("rejected SIB corruption", exc)
    else:
        raise AssertionError("accepted corrupt element scale")


with tempfile.TemporaryDirectory(dir="work") as scratch:
    tmp = Path(scratch).resolve()
    archive = Path(sys.argv[1])
    assert sha(archive.read_bytes()) == CRATE == json.loads((VENDOR/"archive-checksums.json").read_text(encoding="utf-8"))[NAME]
    with tarfile.open(archive) as tar:
        tar.extractall(tmp, filter="data")
    source = (tmp/NAME/"src/raw/mod.rs").read_bytes()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == NODE
    print(NODE, NAME, CRATE, "raw", sha(source))
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        replay(tmp, *static(image, ELFFile(file), source.decode().splitlines()))

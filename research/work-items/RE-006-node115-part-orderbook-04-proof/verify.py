"""Offline producer placement and selected staged-drop edge, Linux #115."""
import hashlib
import io
import json
import re
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-006-node115-orderbook-fde-rebuild"
OLD = HERE.parent / "RE-006-i3915-orderbook-relocations-wave1"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def unique(items):
    (item,) = items
    return item


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(d):
    # Complete qty, user_state and book modules, omitting unrelated CGUs.
    src = (BASE / "lib_pie.rs").read_bytes().splitlines(keepends=True)[:108]
    (d / "book.rs").write_bytes(b"".join(src))
    base = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level=3"]
    version = subprocess.check_output(base[:2] + ["-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", version)
    print(version, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print("book.rs", sha(b"".join(src)), "stubs.rs", sha((BASE / "stubs.rs").read_bytes()))
    subprocess.run(base + ["--crate-name", "ob_stubs", "--crate-type=rlib",
                           str(BASE / "stubs.rs"), "-o", "libob_stubs.rlib"], cwd=d, check=True)
    subprocess.run(base + ["--crate-name", "ob_pie", "--crate-type=lib", "-C",
                           "overflow-checks=yes", "-C", "codegen-units=16", "-C",
                           "save-temps", "-C", "relocation-model=pie", "--extern",
                           "ob_stubs=libob_stubs.rlib", "-L", "dependency=.", "book.rs"],
                   cwd=d, check=True)
    return ELFFile(io.BytesIO(unique(p.read_bytes() for p in d.glob("*.rcgu.o")
                                     if b"ob_modify_order_sz_t25da200" in p.read_bytes())))


def read(va, n):
    pos = unique(elf.address_offsets(va, n))
    return image[pos:pos+n]


def s32(data, off=0):
    return struct.unpack_from("<i", data, off)[0]


def check_fde(pc):
    # Decode actual zR / zPLR pcrel-sdata4 records, checking the index.
    end, f, cie, lsda = index[pc]
    frame = read(f, 21)
    require(f+4-s32(frame, 4) == cie and f+8+s32(frame, 8) == pc and
            pc+s32(frame, 12) == end, "FDE")
    if lsda:
        require(frame[16] == 4 and f+17+s32(frame, 17) == lsda, "LSDA link")
    return read(pc, end-pc)


def dis(data, start):
    ins = list(md.disasm(data, start))
    require(sum(i.size for i in ins) == len(data), "incomplete decode")
    return {i.address-start: i for i in ins}


def desc(i):
    return (i.mnemonic + " " + i.op_str).strip()


def got(addr):
    return unique(a for a, t in relative.items() if lo <= a < hi and t == addr)


def helper(pc, name):
    require(name in labels[pc], name)
    return dis(check_fde(pc), pc)


def dispatch(pc, stride, corrupt=False):
    ins = helper(pc, f"{stride} B element")
    require(desc(ins[0x138]) == f"add r14, {stride:#x}", "inner stride")
    code = [desc(i) for off, i in ins.items() if 0x11 <= off < 0x3b]
    require(code[:6] == ["mov rcx, qword ptr [rdi]", "sub rcx, 2", "mov eax, 7",
                         "cmovae rax, rcx", "cmp rax, 7", f"ja {pc+0x27c:#x}"]
            and code[7:] == ["movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx",
                             "jmp rax"], "drop switch")
    lea = ins[0x2b]
    require(desc(lea).startswith("lea rcx, [rip "), "table base")
    table = lea.address + lea.size + lea.disp
    entries = read(table, 32)
    if corrupt:
        entries = entries[4:8] + entries[4:]
    dest = table+s32(entries)
    epilogue = [desc(i) for off, i in ins.items() if dest <= pc+off < dest+15]
    require(epilogue == ["add rsp, 0x78", "pop rbx", "pop r12", "pop r13", "pop r14",
                         "pop r15", "pop rbp", "ret"], "tag 2 epilogue")
    print("switch", " | ".join(code))
    print(f"drop {pc:#x} table={table:#x} entry0={entries[:4].hex()} -> {dest:#x}",
          " | ".join(epilogue))


def rejected(fn, reason):
    try:
        fn()
    except ValueError as exc:
        require(str(exc) == reason, "unexpected rejection")
        print("control rejected:", reason)
        return
    raise ValueError("control accepted")


def place(obj, row, width, peer, stride):
    pc = row["start"]
    # Nearest registered equivalent release of the corresponding iterator element.
    matches = [a for a, label in labels.items() if f"(0x{peer:x})" in label
               and "exact copy" in label and f"{stride} B element" in label]
    drop = unique(a for a in matches if abs(a-pc) == min(abs(b-pc) for b in matches))
    dispatch(drop, stride)
    rejected(lambda: dispatch(drop, stride, True), "tag 2 epilogue")
    grow = unique(a for a in growth if desc(growth[a][0x2c]) == f"mov r9d, {width:#x}")
    print(f"width={width} grow {got(grow):#x}->{grow:#x} {desc(growth[grow][0x26])}",
          desc(growth[grow][0x2c]), desc(growth[grow][0x35]))
    section = obj.get_section_by_name(row["compiled_section"])
    raw = section.data()
    require(sha(raw) == row["source"]["body_sha256"], "registered object")
    print(section.name, raw.hex())
    rel = obj.get_section_by_name(".rela" + section.name)
    symtab = obj.get_section(rel["sh_link"])
    predicted = bytearray(raw)
    fields = set()
    unresolved = set()
    for r in rel.iter_relocations():
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        sym = symtab.get_symbol(r["r_info_sym"])
        sec = obj.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
        name = sym.name or sec.name
        require(add == -4 and raw[off:off+4] == bytes(4), "RELA")
        fields.update(range(off, off+4))
        target = None
        if kind == 9:
            target = unique(value for key, value in {**slots, "grow_one": got(grow)}.items()
                            if key in name)
        elif kind == 4:
            if "drop_in_place" in name and f"OuterDiff{width:x}" in name:
                target = drop
            elif name == "_Unwind_Resume":
                target = resume
        elif kind == 2 and name.startswith(".rodata"):
            literal = sec.data()
            require(ro.count(literal) > 1, "literal ambiguity")
            print("literal copies", ro.count(literal))
        elif kind == 2 and sec and sec.data() == struct.pack("<4Q", 0, 0, 1, 0):
            vrel = unique(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
            formatter = obj.get_section(symtab.get_symbol(vrel["r_info_sym"])["st_shndx"])
            require(vrel["r_offset"] == 24 and vrel["r_info_type"] == 1 and
                    vrel["r_addend"] == 0 and "TryFromIntError" in formatter.name, "Debug vtable")
            print("vtable +18 R_X86_64_64", formatter.name, "-> 0x2384d00")
            target = vtable
        if target is None:
            require(kind == 2, "unknown call")
            unresolved.add(off)
        else:
            struct.pack_into("<i", predicted, off, target+add-(pc+off))
        print(f"+{off:03x} {kind} {add} {name}", hex(target) if target else "open")
    require(unresolved == {0xd6, 0x115, 0x13c, 0x17b, 0x19a, 0x1a8} and len(fields) == 68,
            "placement scope")
    return pc, raw, predicted, fields, unresolved, drop


def compare(plan):
    pc, raw, predicted, fields, unresolved, drop = plan
    target = check_fde(pc)
    require(len(raw) == len(target) == 471, "length")
    before = {j for j, b in enumerate(raw) if b != target[j]}
    after = {j for j, b in enumerate(predicted) if b != target[j]}
    require(len(before) == 67 and before <= fields, "baseline")
    require(after == {o+i for o in unresolved for i in range(4)}, "residual")
    print("target sha256", sha(target), "placed sha256", sha(predicted))
    print(f"{pc:#x} raw={471-len(before)}/471 placed={471-len(after)}/471",
          "remaining", " ".join(f"+{o:x}={target[o:o+4].hex()}" for o in sorted(unresolved)))
    print("placed", predicted.hex())
    ins = dis(target, pc)
    # Adjacent-slot negative control on the actual producer's grow operand.
    def check_growth(data):
        i = dis(data, pc)[0xa1]
        require(i.address+i.size+i.disp == pc+0xa7+s32(predicted, 0xa3), "grow GOT")
    check_growth(target)
    damaged = bytearray(target)
    damaged[0xa3] ^= 8
    rejected(lambda: check_growth(damaged), "grow GOT")
    # Header is LPStart omitted, indirect pcrel type table, ULEB call sites.
    # First tuple (158,9,444,0) covers only the grow call, excluding memcpy.
    lsda = read(index[pc][3], 10)
    require(lsda == bytes.fromhex("ff9b1d01179e0109bc03"), "LSDA site")
    require(read(index[pc][3]+10, 1) == b"\0", "cleanup action")
    print("LSDA", hex(index[pc][3]), lsda.hex()+"00")
    for off, i in ins.items():
        if off in (0x1b, 0x34, 0x8a) or 0x93 <= off < 0xcb or off >= 0x1bc:
            print(f"{i.address:x} {desc(i)}")
    require(desc(ins[0x8a]) == "mov qword ptr [rsp + 0x10], 2" and
            desc(ins[0x9c]) == f"jne {pc+0xa7:#x}" and
            desc(ins[0x1bc]) == "mov rbx, rax" and
            desc(ins[0x1bf]) == "lea rdi, [rsp + 0x10]" and
            desc(ins[0x1c4]) == f"call {drop:#x}" and
            desc(ins[0x1c9]) == "mov rdi, rbx" and
            desc(ins[0x1cc]) == f"call {resume:#x}", "staged cleanup")


if __name__ == "__main__":
    image = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "target")
    print("node115", SHA)
    elf = ELFFile(io.BytesIO(image))
    require(elf["e_machine"] == "EM_X86_64", "architecture")
    index = {}
    with open("work/index/node-115-fde.tsv") as f:
        next(f)
        for line in f:
            a, end, _, _, frame, cie, lsda, _ = line.split("\t")
            index[int(a, 16)] = tuple(int(x or "0", 16) for x in (end, frame, cie, lsda))
    labels = {}
    with open("docs/PROGRESS.md") as f:
        for line in f:
            m = re.search(r"\| `(0x[0-9a-f]+)\.\.", line)
            if m:
                labels[int(m[1], 16)] = line.split("](..")[0]
    relative = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if k == 8}
    g = elf.get_section_by_name(".got")
    lo, hi = g["sh_addr"], g["sh_addr"]+g["sh_size"]
    dyn = elf.get_section_by_name(".dynsym")
    memcpy = unique(a for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                    if k & 0xffffffff == 6 and dyn.get_symbol(k >> 32).name == "memcpy")
    plt = elf.get_section_by_name(".plt")
    resume = plt["sh_addr"] + 16*unique(i for i, r in enumerate(
        elf.get_section_by_name(".rela.plt").iter_relocations(), 1)
        if dyn.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume")
    slots = {"memcpy": memcpy}
    for key, addr, label in [("bug_log", 0x4524e40, "overflow_event"),
                             ("unwrap_failed", 0x1680c30, "unwrap_failed"),
                             ("panic_in_cleanup", 0x1680cab, "panic_in_cleanup")]:
        helper(addr, label)
        slots[key] = got(addr)
        print(key, hex(slots[key]), "->", hex(addr))
    growth = {a: helper(a, "grow_one") for a in (0x5962310, 0x59630a0)}
    helper(0x5963650, "finish_grow")
    print("memcpy", hex(memcpy), "_Unwind_Resume@plt", hex(resume))
    for h in growth.values():
        require(desc(h[0x26]) == "mov r8d, 8" and desc(h[0x35]) == "call 0x5963650", "layout")
    rodata = elf.get_section_by_name(".rodata")
    ro = rodata.data()
    fmt = helper(0x2384d00, "TryFromIntError")
    require(read(fmt[0x20].address+7+fmt[0x20].disp, 15) == b"TryFromIntError", "fmt literal")
    vtable = unique(a-24 for a, t in relative.items() if t == 0x2384d00 and
                    read(a-24, 24) == struct.pack("<3Q", 0, 0, 1))
    rows = json.loads((OLD / "previous.json").read_text())["windows"]
    with tempfile.TemporaryDirectory(dir="work") as d:
        obj = build(Path(d))
        plans = [place(obj, unique(r for r in rows if r["start"] == a), width, peer, inner)
                 for a, width, peer, inner in [(0x25da200, 712, 0x2777790, 648),
                                              (0x25da3e0, 696, 0x2776340, 632)]]
        for plan in plans:
            compare(plan)

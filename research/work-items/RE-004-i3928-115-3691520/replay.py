# SPDX-License-Identifier: MIT
"""Static only. Run at repository root with python3 -I."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-001-node115-staking-l1-vote")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TREE = 0x392cc20
MAP = 0x36cf7f0
MD = Cs(CS_ARCH_X86, CS_MODE_64)
RUST = ["rustc"]


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return sha256(b).hexdigest()


def read(f, pos, size):
    f.seek(pos)
    b = f.read(size)
    require(len(b) == size, "short read")
    return b


def frame(f, va, size, pos):
    length, cie, pc, span = unpack("<IIiI", read(f, pos, 16))
    require(length >= 12 and cie and (pc + pos + 8, span) == (va, size), "FDE")
    data = read(f, va - 0x1000, size)
    print(f"FDE {pos:#x} {va:#x}..{va+size:#x}", digest(data))
    return data


def sites(data, va, expected):
    ins = {i.address: i for i in MD.disasm(data, va)}
    require(sum(i.size for i in ins.values()) == len(data), "decode")
    for addr, op in expected.items():
        i = ins[addr]
        require(i.mnemonic + " " + i.op_str == op, hex(addr))
        print(hex(addr), i.bytes.hex(), op)


def build(tmp, flags):
    args = ["--target=x86_64-unknown-linux-gnu", "--emit=obj", "--crate-type=lib",
            "-O", *flags, "layout.rs"]
    print("rustc", *args)
    check_output(RUST + args, cwd=tmp)
    raw = (tmp / "layout.o").read_bytes()
    e = ELFFile(BytesIO(raw))
    s, = [s for s in e.iter_sections() if s.name.startswith(".text.")
          and "drop_in_place" in s.name and "BTreeMap" in s.name]
    sym, = [x for x in e.get_section_by_name(".symtab").iter_symbols()
            if x.name == s.name[6:]]
    body = s.data()
    require(sym["st_size"] == len(body) and sym["st_value"] == 0, "symbol")
    print("body", len(body), digest(body))
    return e, s, body


def relocs(e, s):
    rel = e.get_section_by_name(".rela" + s.name)
    syms = e.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        section = sym["st_shndx"]
        ref = e.get_section(section) if isinstance(section, int) else None
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym, ref


def operands(f, e, s, target):
    # Only these six disp32 fields in the tree drop.
    expected = [(51, 9), (690, 9), (781, 9), (824, 9), (831, 2), (837, 9)]
    rows = list(relocs(e, s))
    require([(r[0], r[1]) for r in rows] == expected, "relocations")
    field = set()
    slots = {}
    for start in range(0x6be8, 0x6be8 + 0x163cc8, 24):
        dest, kind, value = unpack("<QQq", read(f, start, 24))
        if dest in (0x64df4a0, 0x64df830, 0x646ebc0, 0x64e8d08):
            require(kind == 8 and dest not in slots, "relative")
            slots[dest] = value
    require(slots == {0x64e8d08: 0x4224b30, 0x64df4a0: 0x635de30, 0x64df830: 0x1680c10,
                      0x646ebc0: 0x43a956}, "destinations")
    print("producer 0x64e8d08 ->", hex(slots[0x64e8d08]))
    for off, kind, add, sym, ref in rows:
        require(add == -4, "addend")
        dst = TREE + off + 4 + unpack_from("<i", target, off)[0]
        require(dst == {831: 0x646ebc0, 837: 0x64df830}.get(off, 0x64df4a0), "disp32")
        field.update(range(off, off+4))
        if kind == 2:
            record = ref.data()
            require(record == read(f, dst-0x2000, 24), "location record")
            (offset, typ, delta, name, path), = relocs(e, ref)
            require((offset, typ, delta, name["st_value"]) == (0, 1, 0, 0), "path pointer")
            _, size, line, column = unpack("<QQII", record)
            filename = read(f, slots[dst], size)
            require(filename == path.data()[:size], "path")
            print(filename.decode().split("/library/")[-1], size, line, column)
        else:
            require(sym.name.endswith("option13unwrap_failed") if off == 837
                    else sym.name == "_rjem_sdallocx", "external symbol")
        print(hex(off), kind, add, sym.name or "Location", hex(dst), hex(slots[dst]))
    return field


def compare(src, target, field, report=False):
    require(len(src) == len(target) == 845, "extent")
    diff = {i for i in range(845) if src[i] != target[i]}
    if report:
        print("raw differing offsets", sorted(diff))
        print("outside relocations", sorted(diff-field))
    # Diagnostic only. Never rewrite either body or discount these differences.
    remaining = diff - field
    for off, size in ((67, 8), (270, 5), (500, 8)):
        def pair(b):
            a, c = MD.disasm(b[off:off+size], off)
            require(a.size + c.size == size, "decode pair")
            return [(i.bytes.hex(), i.mnemonic, i.op_str) for i in (a, c)]
        left, right = pair(src), pair(target)
        require(left == right[::-1], "pair order")
        if report:
            print(hex(off), "object", left, "target", right)
        remaining -= set(range(off, off+size))
    require(not remaining, "other differences")


def main():
    print(HERE.name, SHA)
    old = (OLD / "offline.log").read_bytes()
    require(digest(old) == "75c790d33b18c84a179bc201f8bf48df5d9e6f7ac14245686d03ed2b07bfbab3", "prior log")
    lines = old.decode().splitlines()
    require((HERE / "original.log").read_text(encoding="utf-8") == "".join(lines[i-1]+"\n" for i in
            (10, 23, 25, 26, 38, 50)), "original excerpt")
    with NODE.open("rb") as f, TemporaryDirectory() as name:
        h = sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
        require(h.hexdigest() == SHA, "target")
        vote = frame(f, 0x3691520, 2964, 0x11eee68)
        wrapper = frame(f, MAP, 39, 0xe036d4)
        target = frame(f, TREE, 845, 0x1226d54)
        sites(vote, 0x3691520, {
            0x3691958: "lea rdi, [rsp + 0x60]", 0x369196d: "call qword ptr [rip + 0x2e57395]",
            0x36919f2: "cmp qword ptr [rsp + 0x60], r13", 0x36919f7: "jne 0x3691bf7",
            0x3691a28: "lea rsi, [rax + 0x60]", 0x3691a31: "movzx eax, word ptr [rax + 0x13e]",
            0x3691a59: "mov edx, 0x14", 0x3691aa9: "mov rax, qword ptr [rax + rbp*8 + 0x140]",
            0x3691b2e: "lea rdi, [rsp + 0x68]", 0x3691b33: "call 0x392cc20",
            0x3691bf7: "lea rdi, [rsp + 0x60]", 0x3691c04: "call 0x4553fd0",
            0x3691edd: "lea rdi, [rsp + 0x60]", 0x3691ee2: "call 0x36cf7f0",
            0x3691fa1: "shl rsi, 5", 0x3692056: "lea rdi, [rsp + 0x60]",
            0x369205b: "call 0x36cf7f0"})
        sites(wrapper, MAP, {0x36cf7fb: "add rdi, 8", 0x36cf7ff: "jmp 0x392cc20",
                            0x36cf80a: "shl rsi, 5"})
        sites(target, TREE, {TREE+42: "mov r15d, 0x140",
                            TREE+89: "movzx ecx, word ptr [rdi + 0x13e]"})
        tmp = Path(name)
        jem = (OLD / "harness/src/jem.rs").read_bytes()
        require(digest(jem) == "80af87b7b35a90c68af68ae8facf58928c901f93baeeb939505003b608fd5f68", "allocator")
        (tmp / "jem.rs").write_bytes(jem)
        (tmp / "layout.rs").write_bytes((HERE / "layout.rs").read_bytes())
        version = check_output(RUST + ["-V"], text=True).strip()
        require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
        print(version)
        flags = ["-Cllvm-args=-inline-threshold=600"]
        require(len(build(tmp, [])[2]) == 155, "default")
        e, s, src = build(tmp, flags)
        require(build(tmp, flags)[2] == src, "repeat")
        field = operands(f, e, s, target)
        compare(src, target, field, True)
        for i in set(range(len(src))) - field:
            bad = bytearray(src)
            bad[i] ^= 1
            try:
                compare(bad, target, field)
            except ValueError:
                continue
            raise ValueError(f"accepted change {i}")
        print("rejected single-bit changes", len(src)-len(field))
        control = build(tmp, flags + ["--cfg=control"])[2]
        require(len(control) == 849, "control")
        sites(control, 0, {42: "mov r15d, 0x170", 89: "movzx ecx, word ptr [rdi + 0x16a]"})
        print("PASS static layout evidence, this transparent-key probe remains unmatched")


if __name__ == "__main__":
    main()

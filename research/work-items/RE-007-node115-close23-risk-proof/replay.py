"""Static #115 comparison. Run from the repository root with assertions enabled."""
import hashlib
import io
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")
packet = Path(__file__).resolve().parent
build = Path("work/c23final")
node = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__)
elf = ELFFile(io.BytesIO(node))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(a, size):
    off = next(elf.address_offsets(a, size))
    return node[off:off + size]


def decode(a, data):
    ins = {i.address: i for i in md.disasm(data, a)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    return ins


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def direct(i):
    assert i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM
    return i.operands[0].imm


def body(a, end):
    return decode(a, read(a, end-a))


# Derive placements before reading either update body.
check = body(0x3c0a5b0, 0x3c0a782)
add = body(0x3c093d0, 0x3c0958e)
clone = body(0x3d37ae0, 0x3d37ce0)
hashfn = direct(check[0x3c0a633])
assert hashfn == direct(check[0x3c0a6c1]) == direct(add[0x3c09498])
lookup = [direct(check[0x3c0a6d6]), direct(check[0x3c0a643])]
assert lookup[1] == direct(add[0x3c094a8]) != lookup[0]
loc = rip(add[0x3c09578])
panic = rip(add[0x3c09588])
assert panic == rip(check[0x3c0a77c])
free = rip(clone[0x3d37cbf])
assert free == rip(clone[0x3d37cd2])
resume = direct(clone[0x3d37cdb])
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
length, line, column = struct.unpack("<QII", read(loc+8, 16))
assert read(rel[loc], length).endswith(b"/indexmap/src/map.rs")
assert (line, column) == (820, 30)
print("peer Location indexmap/src/map.rs", line, column, "free/panic GOT pointees", hex(rel[free]), hex(rel[panic]))

version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
print(version)
args = ["--offline", "--locked", "--release", "-j2", "--manifest-path", str(packet/"Cargo.toml"),
        "--target-dir", str(build), "-q"]
for mode, extra in [("rustc", ["--", "-Csave-temps"]), ("test", [])]:
    with open(build.parent / ("close23-" + mode + ".log"), "w") as log:
        subprocess.run(["cargo", "+1.95.0", mode, *args, *extra], stdout=log, stderr=log, check=True)
    if mode == "test":
        assert "1 passed; 0 failed" in Path(log.name).read_text()
        print("replace_boundaries PASS")
sections = {}
for path in sorted((build/"release/deps").glob("descriptions-*.descriptions.*.rcgu.o")):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    for s in obj.iter_sections():
        if s.name.startswith((".text.", ".data.rel.ro.")):
            sections.setdefault(s.name, []).append((obj, s))


def unique(fragment, prefix):
    [(obj, sec)] = [pair for k, v in sections.items() if k.startswith(prefix) and fragment in k for pair in v]
    return obj, sec


def compare(a, raw, fields, target, delta):
    # Predict displacements as integers. Neither text buffer is rewritten.
    mask = set()
    for off, symbol, addend in fields:
        expected = symbol + addend - (a + off)
        if struct.unpack_from("<i", target, off)[0] != expected:
            raise ValueError("placement")
        mask.update(range(off, off+4))
    diff = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y and i not in mask]
    if diff != [delta, delta+4, *range(delta+25, delta+34)]:
        raise ValueError("instruction")
    for code, threshold, branch, stores in [(raw, 3000, "jbe", [0, 24]), (target, 3001, "jb", [24, 0])]:
        ins = decode(a, code)
        cmp = ins[a+delta-3]
        j = ins[a+delta+4]
        assert cmp.mnemonic == "cmp" and cmp.op_str == f"r14, 0x{threshold:x}"
        assert j.mnemonic == branch and j.operands[0].imm == a+delta+63
        writes = list(md.disasm(code[delta+25:delta+34], 0))
        assert [i.operands[0].mem.disp for i in writes] == stores
        assert {i.op_str for i in writes if i.mnemonic == "mov"} == {
            "word ptr [rbx], 0x158", "qword ptr [rbx + 0x18], r14"}
    return diff


for idx, (name, slot, fde, offset) in enumerate([
        ("outcome", 0x64e7d68, 0x1242fd0, 0x191),
        ("question", 0x64e7d90, 0x124306c, 0x5ce)]):
    a = rel[slot]
    cie, pc, size, aug, lsda = struct.unpack("<IiIBi", read(fde+4, 17))
    assert fde+4-cie == 0x103d604 and fde+8+pc == a and aug == 4
    callers = []
    for base in (0x2c59960, 0x55cfe90, 0x55d1ff0):
        site = base + offset
        i = next(md.disasm(read(site, 6), site))
        assert i.mnemonic == "call" and rip(i) == slot
        callers.append(hex(site))
    print(name, hex(a), size, "LSDA", hex(fde+17+lsda), "callers", *callers)
    obj, sec = unique(f"12descriptions{len(name)}{name}17", ".text.")
    # Follow the object's two PC32 edges from the same FDE.
    frame = obj.get_section_by_name(".eh_frame").data()
    relocs = obj.get_section_by_name(".rela.eh_frame")
    symbols = obj.get_section(relocs["sh_link"])
    links = {r["r_offset"]: obj.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"])
             for r in relocs.iter_relocations() if r["r_info_type"] == 2 and not r["r_addend"]}
    [start] = [k-8 for k, v in links.items() if v.name == sec.name]
    table = links[start+17]
    assert table.name == sec.name.replace(".text.", ".gcc_except_table.")
    assert len(table.data()) == 16 and table.data() == read(fde+17+lsda, 16)
    count = struct.unpack_from("<I", frame, start)[0]
    assert frame[start+12:start+17] == read(fde+12, 5)
    cfi = frame[start+21:start+4+count].rstrip(b"\0")
    target_count = struct.unpack("<I", read(fde, 4))[0]
    assert cfi == read(fde+21, target_count-17).rstrip(b"\0")
    print("CFI excluding trailing nops", cfi.hex(), "LSDA", table.data().hex())
    raw = sec.data()
    assert len(raw) == size
    print("object", raw.hex())
    target = read(a, size)
    print("target", target.hex())
    rs = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rs["sh_link"])
    expected = [(4, "4hash17", hashfn), (4, "12get_index_of17", lookup[idx]),
                *[(9, "_rjem_sdallocx", free)]*3, (2, "anon.", loc),
                (9, "panic_bounds_check", panic), (9, "_rjem_sdallocx", free),
                (4, "_Unwind_Resume", resume)]
    fields = []
    for r, (kind, key, addr) in zip(rs.iter_relocations(), expected, strict=True):
        sym = syms.get_symbol(r["r_info_sym"]).name
        off = r["r_offset"]
        assert key in sym and r["r_info_type"] == kind and r["r_addend"] == -4
        if kind == 2:
            _, data = unique(sym, ".data.rel.ro.")
            assert data.data()[16:24] == read(loc+16, 8)
        if "get_index_of" in sym:
            _, helper = unique(sym, ".text.")
            assert len(helper.data()) == 244
            distances = [sum(x != y for x, y in zip(helper.data(), read(h, 244))) for h in lookup]
            assert distances[idx] < distances[1-idx]
            print("lookup raw distances outcome/question", *distances)
        fields.append((off, addr, -4))
        print(hex(off), {4:"PLT32", 9:"GOTPCREL", 2:"PC32"}[kind], sym, "-4", hex(addr))
    delta = 162 - idx*10
    diff = compare(a, raw, fields, target, delta)
    print("raw equal", sum(x == y for x, y in zip(raw, target)), "placed equal", size-len(diff), "residual offsets", diff)
    for pos, reason in [(fields[1][0], "placement"), (0, "instruction")]:
        bad = bytearray(target)
        bad[pos] ^= 1
        try:
            compare(a, raw, fields, bad, delta)
        except ValueError as err:
            assert str(err) == reason
            print("rejected", reason, "bit flip at", hex(pos))
        else:
            raise AssertionError("accepted corruption")

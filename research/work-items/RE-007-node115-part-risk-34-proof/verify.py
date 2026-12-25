"""Static FDE, instruction and ELF edge checks. Run from repository root."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires Python assertions")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__, flush=True)
subprocess.run(["bash", packet / "build.sh"], check=True)
elf = ELFFile(target.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rela = elf.get_section_by_name(".rela.dyn").data()
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", rela) if t == 8}


def read(a, n):
    elf.stream.seek(next(elf.address_offsets(a, n)))
    data = elf.stream.read(n)
    assert len(data) == n
    return data


def body(a, pos, size):
    length, cie, delta, span = struct.unpack("<IIiI", read(pos, 16))
    assert length >= 12 and pos + 8 + delta == a and span == size
    assert read(pos + 4 - cie + 4, 4) == bytes(4)
    return read(a, span)


def decode(a, data):
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    return {i.address: i for i in ins}


def slot(i):
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def location(a):
    n, line, col = struct.unpack("<QII", read(a + 8, 16))
    return read(relative[a], n).decode().split("/")[-1], line, col


def section(obj, fragment):
    result, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and fragment in s.name]
    return result


def compare(obj, sec, a, fde, size):
    data = sec.data()
    actual = body(a, fde, size)
    assert len(data) == size
    ins = decode(a, actual)
    branches = [i.operands[0].imm for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(dest in ins for dest in branches)
    print(f"FDE {fde:#x} {a:#x}+{size} internal jumps={len(branches)} {sec.name}")
    print(data.hex())
    fields = {}
    mask = set()
    rel = obj.get_section_by_name(".rela" + sec.name)
    for r in rel.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        assert kind in (2, 4, 9) and r["r_addend"] == -4 and data[off:off+4] == bytes(4)
        i, = [i for i in ins.values() if i.address + i.size == a + off + 4]
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4
            dest = i.operands[0].imm
        elif kind == 9:
            dest = slot(i)
        else:
            assert i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP
            dest = i.address + i.size + i.disp
        fields[off] = (dest, name)
        mask.update(range(off, off + 4))
        extra = f" -> {relative[dest]:#x}" if kind == 9 else str(location(dest)) if kind == 2 else ""
        print(f" +{off:x} type={kind} A=-4 {name} {i.address:#x} {i.mnemonic} {i.op_str} => {dest:#x} {extra}".rstrip())
    diff = {j for j, (x, y) in enumerate(zip(data, actual)) if x != y}
    print(f" raw={size-len(diff)}/{size} masked={len(mask)} residual={sorted(diff-mask)}")
    assert not diff - mask and len(mask) == 4 * len(fields)
    return fields, ins


def reject(label, check):
    try:
        check()
    except AssertionError:
        print("rejected", label)
        return
    raise ValueError(label)


def run():
    pair, quote = [ELFFile(Path("work/r34proof", key + ".o").open("rb")) for key in ("pair", "counter")]
    q = section(quote, "counter_quote")
    p, ins = compare(pair, section(pair, "read_pair"), 0x46deb90, 0xef72c0, 285)
    assert set(p) == {0x62, 0xba, 0xfd, 0x109, 0x110, 0x119}
    assert p[0xfd] == p[0x110] and location(p[0xfd][0]) == ("books.rs", 14, 16)
    peer = decode(0x3d19aa0, body(0x3d19aa0, 0x12598f0, 1477))[0x3d19d23]
    got = slot(peer)
    print(f"peer {peer.address:#x} {peer.mnemonic} {peer.op_str} -> {got:#x}")
    target_sym = q.name.removeprefix(".text.")
    symbol, = quote.get_section_by_name(".symtab").get_symbol_by_name(target_sym)
    assert quote.get_section(symbol["st_shndx"]).name == q.name and symbol["st_size"] == 454

    def edges(record):
        addr, kind, value = struct.unpack("<QQq", record)
        assert (addr, kind, value) == (got, 8, 0x3c06980)
        for off in (0x62, 0xba):
            assert p[off] == (got, target_sym)

    index, = [j for j, (addr, _, _) in enumerate(struct.iter_unpack("<QQq", rela)) if addr == got]
    record = rela[24*index:24*(index+1)]
    edges(record)
    print("R_X86_64_RELATIVE", record.hex())
    bad = bytearray(record)
    bad[16] ^= 1
    reject("corrupt RELA addend bit 0", lambda: edges(bad))
    for i in ins.values():
        if i.mnemonic in ("jae", "jne", "sete", "test") or "0x108" in i.op_str or "[rbx" in i.op_str:
            print(f" {i.address:x} {i.mnemonic} {i.op_str}")
    fields, _ = compare(quote, q, 0x3c06980, 0xe5050c, 454)
    assert len(fields) == 10 and p[0x109] == p[0x119] == fields[0x1ac] == fields[0x1c2]
    assert fields[0x61] == fields[0xdc] and fields[0x61][0] == 0x47172c0
    h = quote.get_section_by_name(fields[0x61][1]).data()
    ht = body(0x47172c0, 0xef9fa4, 371)
    print("hash unresolved built/target", len(h), len(ht), "prefix differences", sum(x != y for x,y in zip(h,ht)))
    print(h.hex())
    hr = quote.get_section_by_name(".rela" + fields[0x61][1])
    for r in hr.iter_relocations():
        sym = quote.get_section(hr["sh_link"]).get_symbol(r["r_info_sym"])
        name = sym.name or quote.get_section(sym["st_shndx"]).name
        print("hash relocation", hex(r["r_offset"]), r["r_info_type"], r["r_addend"], name)
    for off, addr, pos in [(0x6f, 0x3ed2180, 0xe6e37c), (0xee, 0x3ed2280, 0xe6e3b8)]:
        dest, name = fields[off]
        assert dest == addr and "get_index_of" in name
        helper = quote.get_section_by_name(name)
        rels, _ = compare(quote, helper, dest, pos, 244)
        assert len(rels) == 8
        other = quote.get_section_by_name(fields[0x6f if off == 0xee else 0xee][1])
        def check_lookup(candidate):
            assert candidate.data()[:min(rels)] == body(dest, pos, 244)[:min(rels)]

        check_lookup(helper)
        reject("swapped get_index_of before first relocation", lambda: check_lookup(other))


run()

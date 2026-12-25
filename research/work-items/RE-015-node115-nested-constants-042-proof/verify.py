"""Offline node #115 warning argument and LimitedDisplay<&Chain> comparison."""
import hashlib
import io
import struct
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("checks require assertions")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


class Image:
    def __init__(self, path, target=False):
        self.data = Path(path).read_bytes()
        if target:
            assert hashlib.sha256(self.data).hexdigest() == digest
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = [s for s in self.elf.iter_sections() if s["sh_flags"] & 2]
        self.dynamic = self.elf.get_section_by_name(".rela.dyn").data()
        self.reload()

    def reload(self):
        self.rel = {addr: addend for addr, info, addend in
                    struct.iter_unpack("<QQq", self.dynamic) if info == 8}

    def read(self, addr, size):
        for s in self.sections:
            off = addr - s["sh_addr"]
            if 0 <= off and off + size <= s["sh_size"] and s["sh_type"] != "SHT_NOBITS":
                pos = s["sh_offset"] + off
                return self.data[pos:pos + size]
        raise ValueError(hex(addr))

    def slot(self, addr):
        assert self.read(addr, 8) == bytes(8)
        return self.rel[addr]


def rip(ins):
    mem, = [o.mem for o in ins.operands if o.type == capstone.CS_OP_MEM
            and o.mem.base == capstone.x86.X86_REG_RIP]
    return ins.address + ins.size + mem.disp


def symbol(token, size):
    addr, = [s["st_value"] for s in symbols.iter_symbols()
             if token in s.name and s["st_size"] == size and s["st_info"]["type"] == "STT_FUNC"]
    return addr


def compare(label, local, addr, size, fields=()):
    assert ends[addr] == addr + size
    a, b = probe.read(local, size), node.read(addr, size)
    diff = [i for i in range(size) if a[i] != b[i]]
    print(f"{label} probe={local:#x} node={addr:#x} raw={size-len(diff)}/{size} diff={diff}")
    print("probe", a.hex())
    print("node ", b.hex())
    rels = {r["r_offset"] - local: r for r in relocations.iter_relocations()
            if local <= r["r_offset"] < local + size}
    assert sorted(rels) == list(fields)
    assert set(diff) <= {i+j for i in fields for j in range(4)}
    destinations = []
    for start, buf in [(local, a), (addr, b)]:
        code = list(md.disasm(buf, start))
        assert sum(i.size for i in code) == size
        by_field = {i.address + i.disp_offset - start: i for i in code if i.disp_size == 4}
        destinations.append([rip(by_field[k]) for k in fields])
        if start == addr and label == "wrapper":
            jumps = [(i.mnemonic, i.operands[0].imm - addr) for i in code if i.group(capstone.CS_GRP_JUMP)]
            assert jumps == [("jne", 115), ("je", 88)]
            assert [i.address-addr for i in code if i.mnemonic == "ret"] == [87, 119]
            print("branches", jumps, "returns +87 +119")
    for k, x, y in zip(fields, *destinations):
        r = rels[k]
        sym = symbols.get_symbol(r["r_info_sym"])
        add = r["r_addend"]
        if r["r_info_type"] == 2:
            kind = "PC32"
            assert x == sym["st_value"] + add + 4
        else:
            kind = "GOTPCREL"
            assert r["r_info_type"] == 9 and add == -4
            assert probe.slot(x) == sym["st_value"] == symbol("core3fmt5write", 448)
        name = sym.name or probe.elf.get_section(sym["st_shndx"]).name
        print(f" +{k} R_X86_64_{kind} {name} A={add} probe={x:#x} node={y:#x}")
    return destinations


def names(image, lengths, table):
    sizes = struct.unpack("<4Q", image.read(lengths, 32))
    assert sizes == (5, 7, 7, 7)
    result = [image.read(image.slot(table+8*i), n) for i, n in enumerate(sizes)]
    assert result == [b"Local", b"Sandbox", b"Testnet", b"Mainnet"], "chain order"
    return result


def writer(image, table):
    assert image.read(table, 24) == struct.pack("<3Q", 0, 16, 8)
    return [image.slot(table+i) for i in (24, 32, 40)]


def warning():
    start = 0x15a12e0
    assert ends[start] == 0x15a2021
    code = list(md.disasm(node.read(start, 0x15a14f9-start), start))
    assert code[-1].address + code[-1].size == 0x15a14f9
    sites = {i.address: i for i in code}
    jumps = [(i.mnemonic, i.operands[0].imm) for i in code if i.group(capstone.CS_GRP_JUMP)]
    assert jumps == [("je", 0x15a1d5d), ("jne", 0x15a1d17)]
    print("warning fallthrough", [(op, hex(dst)) for op, dst in jumps])
    for va, expected in [
        (0x15a1303, "mov byte ptr [rsp + 0xf], dl"),
        (0x15a142b, "lea rax, [rsp + 0xf]"),
        (0x15a1430, "mov qword ptr [rsp + 0x120], rax"),
        (0x15a14a3, "lea r12, [rsp + 0x120]"),
        (0x15a14ab, "mov qword ptr [rsp + 0x40], r12"),
        (0x15a14b0, "lea rax, [rip"),
        (0x15a14b7, "mov qword ptr [rsp + 0x48], rax"),
        (0x15a14e7, "lea rdi, [rip"),
        (0x15a14ee, "lea rsi, [rsp + 0x10]"),
        (0x15a14f3, "call qword ptr [rip"),
    ]:
        i = sites[va]
        text = i.mnemonic + " " + i.op_str
        assert text.startswith(expected)
        print(hex(va), i.bytes.hex(), text)
    assert rip(sites[0x15a14b0]) == 0x14ce860
    assert node.slot(rip(sites[0x15a14f3])) == 0x5c9b830
    template = rip(sites[0x15a14e7])
    pieces = [b"", b" WARN >>> ", b" @@ ", b" @@ [chain: ", b"] @ [binary_index: ",
              b"] @ [prev_downloaded_index: ", b"]\n\n"]
    expected = b"\xc0".join(bytes([len(p)]) + p if p else b"" for p in pieces) + b"\0"
    assert node.read(template, len(expected)) == expected
    print(hex(template), expected, "slot 3 -> wrapper, _print 0x5c9b830")


def corrupt(slot, replacement, check, reason):
    original = node.dynamic
    entry = struct.pack("<QQq", slot, 8, node.slot(slot))
    assert original.count(entry) == 1
    node.dynamic = original.replace(entry, struct.pack("<QQq", slot, 8, replacement))
    node.reload()
    try:
        check()
    except AssertionError as error:
        assert str(error) == reason
        print("rejected corrupt RELATIVE", hex(slot), "->", hex(replacement), reason)
    else:
        raise AssertionError("control survived")
    finally:
        node.dynamic = original
        node.reload()


print("python", sys.version.split()[0], "capstone", capstone.__version__, "pyelftools", elftools.__version__)
node = Image("artifacts/node/115/hl-node", True)
print("node", digest)
ends = {f["start"]: f["end"] for f in fde_extents(node.data)[1]}
probe = Image("work/042/probe")
symbols = probe.elf.get_section_by_name(".symtab")
relocations = probe.elf.get_section_by_name(".rela.text")
warning()
built, target = compare("wrapper", symbol("LimitedDisplay", 120), 0x14ce860, 120,
                        (26, 38, 45, 61, 103))
for image, (_, vt, fmt, got, suffix) in zip((probe, node), (built, target)):
    assert image.read(fmt, 2) == b"\xc0\0" and image.read(suffix, 5) == b"[...]"
    print("writer", hex(vt), [hex(x) for x in writer(image, vt)], "write", hex(image.slot(got)))
ref, chain = compare("borrowed", built[0], target[0], 47, (12, 23))
assert target[0] == 0x14c2880
assert names(probe, *ref) == names(node, *chain)
print("Chain", names(node, *chain))
local_methods = writer(probe, built[1])


def methods():
    result = writer(node, target[1])
    assert result == [0x14cd3b0, 0x14c3e40, 0x14c3f60], "writer order"
    return result


for label, a, b, n in zip(("write_str", "write_char", "write_fmt"), local_methods, methods(), (73, 251, 19)):
    pair = compare(label, a, b, n, (9, 15) if n == 19 else ())
    if n == 19:
        assert pair == [[x[1], x[3]] for x in (built, target)]
compare("core::fmt::write", probe.slot(built[3]), node.slot(target[3]), 448)
corrupt(chain[1]+16, node.slot(chain[1]+24), lambda: names(node, *chain), "chain order")
corrupt(target[1]+24, methods()[1], methods, "writer order")
print("PASS")

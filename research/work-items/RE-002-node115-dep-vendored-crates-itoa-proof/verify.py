"""Offline RE-002 #3929. Run from the repository root, passing two crate archives."""
import hashlib
import io
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

def digest(data):
    return hashlib.sha256(data).hexdigest()


target = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #3929 node115", digest(target))
print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__,
      subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
probe = Path(__file__).resolve().parent.parent / "RE-002-node115-itoa-link/writers.rs"
assert digest(probe.read_bytes()) == "48dd4b376965de8d71f1b0917413b473c01ef4f97c845498243297b89df10431"


def build(path, version, pin, edition):
    archive = Path(path).read_bytes()
    assert digest(archive) == pin
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        with tarfile.open(fileobj=io.BytesIO(archive)) as package:
            package.extractall(tmp, filter="data")
        flags = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                 "-Copt-level=3", "-Coverflow-checks=yes"]
        subprocess.run(flags + ["--crate-type=rlib", "--edition=" + edition, "--crate-name=itoa",
                                f"itoa-{version}/src/lib.rs"], cwd=tmp, check=True)
        subprocess.run(flags + ["--crate-type=lib", "--edition=2021", "--emit=obj",
                                "--extern", "itoa=libitoa.rlib", probe], cwd=tmp, check=True)
        obj = ELFFile(io.BytesIO((Path(tmp) / "writers.o").read_bytes()))
    section, = [s for s in obj.iter_sections() if s.name.startswith(".text.")
                and "Sealed$u20$for$u20$u64$GT$5write" in s.name]
    print(version, pin, section.name, len(section.data()), digest(section.data()))
    return obj, section


obj, writer = build(sys.argv[1], "1.0.11",
                    "49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b", "2018")
_, newer = build(sys.argv[2], "1.0.19",
                 "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4", "2021")
assert len(newer.data()) != len(writer.data()) == 322
symtab = obj.get_section_by_name(".symtab")
fields = []
for r in obj.get_section_by_name(".rela" + writer.name).iter_relocations():
    sym = symtab.get_symbol(r["r_info_sym"])
    assert r["r_addend"] == -4 and sym["st_value"] == 0
    if r["r_info_type"] == 2:
        data = obj.get_section(sym["st_shndx"])
        if data.name.startswith(".rodata."):
            table = data.data()
            assert table == b"".join(b"%02d" % i for i in range(100))
            key = "table"
        else:
            assert data.name.startswith(".data.rel.ro.")
            rel, = obj.get_section_by_name(".rela" + data.name).iter_relocations()
            assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 1, 0)
            src = obj.get_section(symtab.get_symbol(rel["r_info_sym"])["st_shndx"]).data()
            size, line, col = struct.unpack_from("<QII", data.data(), 8)
            assert src[:size] == b"itoa-1.0.11/src/lib.rs" and (line, col) == (224, 1)
            key = "loc"
    else:
        assert r["r_info_type"] == 9
        key = re.search(r"panic_const_(sub|add)_overflow$", sym.name)[1]
    fields.append((r["r_offset"], key))
assert [k for _, k in fields] == ["table"] * 3 + ["loc", "sub", "loc", "add"]
print("PC32 data / GOTPCREL helpers, A=-4", fields)

elf = ELFFile(io.BytesIO(target))
relative = {a: v for a, typ, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if typ == 8}
vendor = b"/home/ubuntu/hl/code_Mainnet/z_vendor/itoa/src/lib.rs"
path_va = target.index(vendor)
assert target.count(vendor) == 1
def valid_location(a, record):
    return relative.get(a) == path_va and struct.unpack_from("<QII", record, 8) == (len(vendor), line, col)


def descriptor(a):
    return target[a - 0x2000:a - 0x2000 + 24]


locations = {a for a, v in relative.items() if v == path_va and valid_location(a, descriptor(a))}
tables = {m.start() for m in re.finditer(table, target)}
print("tables, locations", len(tables), len(locations), hex(path_va), line, col)
assert (len(tables), len(locations)) == (34, 28)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rows = {}
with open("work/index/node-115-fde.tsv") as stream:
    next(stream)
    for row in stream:
        a, end, _, _, fde, cie, *_ = row.split()
        rows[int(a, 16)] = (int(end, 16), int(fde, 16), int(cie, 16))


def body(a):
    end, fde, cie = rows[a]
    # Pinned .eh_frame uses pcrel sdata4 for these entries.
    back, delta, size = struct.unpack_from("<IiI", target, fde + 4)
    assert (fde + 4 - back, fde + 8 + delta, a + size) == (cie, a, end)
    return target[a - 0x1000:end - 0x1000]


def decode(a):
    data = body(a)
    ins = {i.address: i for i in md.disasm(data, a)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


slots = {}
for key, slot, msg in [("add", 0x64df520, b"add"), ("sub", 0x64df848, b"subtract")]:
    helper = relative[slot]
    lea, = [i for i in decode(helper).values() if i.mnemonic == "lea"]
    assert target.startswith(b"attempt to " + msg + b" with overflow", rip(lea))
    slots[key] = slot
    print(key, hex(slot), "RELATIVE", hex(helper), "literal", hex(rip(lea)))


def peer(a):
    ins = list(decode(a).values())
    refs = [rip(i) for i in ins if i.mnemonic == "lea" and "rip" in i.op_str]
    t, _, _, loc, _ = refs
    assert refs == [t] * 3 + [loc] * 2 and t in tables and loc in locations
    assert [rip(i) for i in ins[-4:] if i.mnemonic == "call"] == [slots["sub"], slots["add"]]
    print("outside peer", hex(a), hex(t), hex(loc))
    return dict(slots, table=t, loc=loc)


def trial(a):
    text = elf.get_section_by_name(".text")
    used = set()
    for m in re.finditer(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text.data()):
        pc = text["sh_addr"] + m.end()
        if not a <= pc < rows[a][0]:
            used.add(pc + 4 + struct.unpack_from("<i", target, pc - 4096)[0])
    t, = tables - used
    loc, = locations - used
    print("outside LEA elimination trial", hex(t), hex(loc))
    return dict(slots, table=t, loc=loc)


def link(a, bases):
    out = bytearray(writer.data())
    for off, kind in fields:
        struct.pack_into("<i", out, off, bases[kind] - 4 - (a + off))
    return bytes(out)


# Select the second signed peer by the adjacent u32 writer's table.
adjacent = 0x46ef430
assert (rows[adjacent][0] + 15) & ~15 == 0x46ef580
shared = [rip(i) for i in decode(adjacent).values() if i.mnemonic == "lea" and "rip" in i.op_str]
assert shared[:3] == [shared[0]] * 3 and shared[0] in tables
signed = peer(0x4671060)
assert shared[0] == signed["table"]
print("adjacent u32", hex(adjacent), "same table", hex(shared[0]))
cases = [(0x25fba40, peer(0x25fb780), 0x22f8440, 0x22f8517),
         (0x46ef580, signed, 0x4593ee0, 0x4594040),
         (0x4dfe400, trial(0x4dfe400), 0x4d94790, 0x4d94af7)]
for a, bases, caller, site in cases:
    broken = bytearray(descriptor(bases["loc"]))
    struct.pack_into("<I", broken, 16, 215)
    assert not valid_location(bases["loc"], broken)
    print("rejected line 215 substituted for 224")
    expected = link(a, bases)
    actual = body(a)
    assert actual == expected
    ins = decode(a)
    jumps = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins for i in jumps)
    assert [rip(i) for i in ins.values() if i.mnemonic == "call"] == [slots["sub"], slots["add"]]
    call = decode(caller)
    assert call[site].mnemonic == "call" and call[site].operands[0].type == cs.CS_OP_IMM
    assert call[site].operands[0].imm == a
    assert call[site + 5].mnemonic == "mov" and call[site + 5].op_str.endswith(("rax", "rdx"))
    print(hex(caller), hex(site), "->", hex(a), "next", call[site+5].op_str,
          "internal jumps", len(jumps), "322/322", digest(actual))
    wrong = link(a, dict(bases, table=next(b["table"] for _, b, _, _ in cases if b != bases)))
    assert wrong != actual
    for offset, _ in fields:
        bad = bytearray(actual)
        bad[offset] ^= 1
        assert bad != expected
    print("rejected 7 damaged fields; wrong identical table mismatch bytes",
          sum(x != y for x, y in zip(wrong, actual)))

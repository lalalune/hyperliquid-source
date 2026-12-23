"""RE-005 static header control flow replay."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

image = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(image).hexdigest()
if not __debug__ or digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    sys.exit("wrong image or assertions disabled")
print(digest, "capstone", capstone.__version__)
sec = {s["name"]: s for s in sections(image)}


def read(name, va, n):
    s = sec[name]
    i = va - s["address"]
    assert 0 <= i <= s["size"] - n
    start = s["offset"] + i
    return image[start:start+n]


fde = {r["start"]: r["end"] for r in fde_extents(image)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
from elftools.elf.elffile import ELFFile
from io import BytesIO

obj = ELFFile(BytesIO(Path(sys.argv[1]).read_bytes()))
symtab = obj.get_section_by_name(".symtab")
def symbol(key):
    s, = [s for s in symtab.iter_symbols() if key in s.name and s["st_info"]["type"] == "STT_FUNC"]
    return s


def fields(section):
    rs = obj.get_section_by_name(".rela" + section.name)
    if rs:
        for r in rs.iter_relocations():
            yield r["r_offset"], r["r_info_type"], symtab.get_symbol(r["r_info_sym"]), r["r_addend"]


def dump(start, data):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return {i.address: i for i in ins}


va = 0x2cdc130
assert fde[va] == 0x2cdc7d1
target = read(".text", va, fde[va]-va)
ins = dump(va, target)
for site in (0x282db3f,0x283192b,0x2b6b16a):
    start, = [a for a,b in fde.items() if a <= site < b]
    print("caller FDE", hex(start), hex(fde[start]))
    for i in md.disasm(read(".text",start,fde[start]-start), start):
        if i.address >= site:
            break
    assert i.address == site and i.mnemonic == "call" and i.operands[0].imm == va
    dump(site,i.bytes)

fn = symbol("decode_header_2cdc130")
section = obj.get_section(fn["st_shndx"])
compiled = section.data()
assert len(compiled) == fn["st_size"]
print("object")
body = dump(0, compiled)
print("raw same offset", sum(a==b for a,b in zip(target,compiled)),len(compiled),len(target))
calls = {}
for off, kind, sym, add in fields(section):
    i, = [i for i in body.values() if i.mnemonic=="call" and i.address+i.size-4==off]
    name = sym.name or obj.get_section(sym["st_shndx"]).name
    print(hex(i.address),kind,name,add)
    calls[i.address] = name


def traces(code, start, roles):
    pending = [(start, (), set())]
    outcomes = []
    while pending:
        pc, events, seen = pending.pop()
        assert pc not in seen
        seen = seen | {pc}
        i = code[pc]
        if i.mnemonic == "ret":
            outcomes.append(events)
            continue
        if i.mnemonic == "call" and pc in roles:
            events += (roles[pc],)
        if i.group(capstone.CS_GRP_JUMP):
            pending.append((i.operands[0].imm, events, seen))
            if i.mnemonic == "jmp":
                continue
        pending.append((pc+i.size, events, seen))
    return sorted(outcomes)


def check(code):
    roles = {}
    for site, dest, role in [(0x2cdc26a,0x2e3c2e0,"direct"),(0x2cdc370,0x2e3c6c0,"timeout"),
                             (0x2cdc513,0x232b370,"option"),(0x2cdc55c,0x2c98b20,"drop")]:
        assert code[site].mnemonic == "call" and code[site].operands[0].imm == dest
        roles[site] = role
    direct = traces(code,0x2cdc26a,roles)
    timed = traces(code,0x2cdc370,roles)
    assert direct == [("direct",)]*3
    assert timed == [("timeout",)]*2 + [("timeout","option")] + [("timeout","option","drop")]*2
    return direct,timed


print("target",check(ins))
roles = {site: role for site,name in calls.items() for key,role in
         [("decode_through_parent","parent"),("decode_optional_qc","option"),("DecodedParent","drop")]
         if key in name}
paths = traces(body,0,roles)
print("object",paths)
assert paths == [("parent",)]*2 + [("parent","option"),("parent","option","drop")]
for site in (0x2cdc457,0x2cdc39e,0x2cdc513,0x2cdc55c):
    bad = bytearray(target)
    bad[site-va+ins[site].imm_offset] ^= 1
    try:
        check({i.address:i for i in md.disasm(bad,va)})
    except (AssertionError,KeyError):
        print("rejected displacement",hex(site))
    else:
        sys.exit("mutation escaped")

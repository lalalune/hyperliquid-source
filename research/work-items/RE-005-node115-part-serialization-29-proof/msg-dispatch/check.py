"""Static Msg dispatch replay. ELF routines shared with header-return."""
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


def match(actual, expected):
    assert actual == expected, (actual, expected)
    changed = bytes([actual[0] ^ 1]) + actual[1:]
    assert changed != expected
    print("match", len(actual), "first bit corruption rejected")


def target(va, end):
    print("FDE", hex(va), hex(fde[va]))
    assert fde[va] == end
    return read(".text", va, end-va)


def compiled(key):
    fn = symbol(key)
    section = obj.get_section(fn["st_shndx"])
    assert len(section.data()) == fn["st_size"]
    print(key)
    dump(0, section.data())
    return section


caller = target(0x2b6aea0, 0x2b6bae9)
ins = dump(0x2b6aea0, caller[:0x2b6af4a-0x2b6aea0])
ins.update(dump(0x2b6b1f0, caller[0x350:0x36c]))
for site, dest in [(0x2b6aec6,0x2cd7d20),(0x2b6af16,0x2cd79c0)]:
    assert ins[site].mnemonic == "call" and ins[site].operands[0].imm == dest
assert ins[0x2b6af30].op_str == "r8, 6" and ins[0x2b6af34].op_str == "0x2b6b1f0"


def referent(site):
    i = ins[site]
    assert i.mnemonic == "lea" and i.operands[1].mem.base == capstone.x86.X86_REG_RIP
    return site+i.size+i.disp


table = referent(0x2b6af3a)
data = read(".rodata", table, 28)
print(hex(table), data.hex())
destinations = [table+x for x, in struct.iter_unpack("<i",data)]
print(*map(hex,destinations))
assert destinations == [0x2b6af4a,0x2b6b20c,0x2b6b104,0x2b6b1b2,0x2b6b06d,0x2b6b2c9,0x2b6b30f]
prefix = compiled("decode_msg_prefix")
refs = list(fields(prefix))
assert [s.name for _,k,s,_ in refs if k==9] == [
    symbol("decode_row_address").name, symbol("LT$u32$").name]
for (_,kind,s,add),site,expected in zip(refs[2:], [0x2b6b1f0,0x2b6b1fd],
                                        [b"Msg",struct.pack("<QII",0,0,6)], strict=True):
    assert kind == 2
    start = s["st_value"]+add+4
    value = obj.get_section(s["st_shndx"]).data()[start:start+len(expected)]
    raw = read(".rodata",referent(site),len(expected))
    print(hex(referent(site)),raw.hex())
    assert raw == expected
    match(value,raw)

slots = {"varint_decode_u32_slow":(0x64e7f70,0x5822490),
         "invalid_varint_discriminant":(0x64e7f78,0x5822700)}
rela = {off:(info,add) for off,info,add in struct.iter_unpack("<QQq",
        read(".rela.dyn",sec[".rela.dyn"]["address"],sec[".rela.dyn"]["size"]))
        if off in (0x64e7f70,0x64e7f78)}
for slot,va in slots.values():
    print("relative",hex(slot),hex(va))
    assert rela[slot] == (8,va)

for key,va,end,jt in [("decode_row_address",0x2cd7d20,0x2cd7d86,None),
                      ("LT$u32$",0x2cd79c0,0x2cd7ab3,0x60be7c),
                      ("varint_decode_u32_slow",0x5822490,0x58225b5,0x935c14),
                      ("invalid_varint_discriminant",0x5822700,0x582270e,None)]:
    raw = target(va,end)
    dump(va,raw)
    section = compiled(key)
    placed = bytearray(section.data())
    print("raw same offset",sum(a==b for a,b in zip(raw,placed)),len(raw))
    for off,kind,s,add in fields(section):
        if kind == 9:
            addr, = [slot for name,(slot,_) in slots.items() if symbol(name).name == s.name]
        else:
            assert kind == 2 and jt
            addr = jt
            jt_sec = obj.get_section(s["st_shndx"])
            result = bytearray(jt_sec.data())
            for pos,k,dest,a in fields(jt_sec):
                assert k == 2 and dest["st_shndx"] == symbol(key)["st_shndx"]
                struct.pack_into("<i",result,pos,va+a-jt-pos)
            print(hex(jt),result.hex())
            assert len(result)==16
            match(bytes(result),read(".rodata",jt,16))
        print(hex(off),kind,hex(addr),add)
        struct.pack_into("<i",placed,off,addr+add-va-off)
    if key == "invalid_varint_discriminant":
        def stores(body):
            ops = [(i.mnemonic,i.op_str) for i in md.disasm(body,0)]
            assert ops[0] == ("mov","rax, rdi") and ops[-1] == ("ret","")
            return sorted(ops[1:-1])
        assert placed != raw and stores(placed) == stores(raw)
        print("negative: store order differs")
    else:
        match(bytes(placed),raw)

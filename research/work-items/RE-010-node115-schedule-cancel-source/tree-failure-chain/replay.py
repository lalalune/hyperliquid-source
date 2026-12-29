"""RE-010. Bind the two dying_next failure edges to core in both ThinLTO builds."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

aliases = Path(__file__).resolve().parent.parent / "tree-aliases"
with contextlib.redirect_stdout(io.StringIO()) as log:
    a = runpy.run_path(str(aliases / "replay.py"))
assert log.getvalue() == (aliases / "trace.txt").read_text(encoding="utf-8")
n = a["n"]
base, image = n["base"], n["image"]
print("node115", base["digest"], "probe", base["sha"](base["expected"]))
name = n["refs"][5][3]
assert name == n["refs"][7][3] and name.endswith("6option13unwrap_failed")
slots = [n["fail"], 0x64df730, 0x64df6b8, 0x64e1f30]
with base["path"].open("rb") as f:
    dyn = n["ELFFile"](f).get_section_by_name(".rela.dyn")
    rows = [(r["r_offset"], r["r_info"], r["r_addend"])
            for r in dyn.iter_relocations() if r["r_offset"] in slots]
assert len(rows) == 4 and all(info == 8 for _,info,_ in rows)
links = {slot:dest for slot,_,dest in rows}
for slot in slots:
    print("RELATIVE", hex(slot), hex(links[slot]))
assert [links[s] for s in slots[:3]] == [0x1680c10, 0x1680e60, 0x1680e80]
assert links[slots[-1]] == 0x5c826c0
assert links[slots[-1]] in n["ends"]

def extract(root, name):
    obj, = root.glob("main.core-*.o")
    result = []
    with obj.open("rb") as f:
        elf = n["ELFFile"](f)
        tab = elf.get_section_by_name(".symtab")
        for suffix in ("9panicking5panic","9panicking9panic_fmt","17rust_begin_unwind"):
            sym, = tab.get_symbol_by_name(name)
            sec = elf.get_section(sym["st_shndx"])
            assert sym["st_value"] == 0 and sym["st_size"] == len(sec.data())
            fields = []
            for rel in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
                ref = tab.get_symbol(rel["r_info_sym"])
                pos, kind = rel["r_offset"], rel["r_info_type"]
                assert rel["r_addend"] == -4 and sec.data()[pos:pos+4] == bytes(4)
                if kind == 2:
                    assert ref["st_value"] == 0
                    literal = elf.get_section(ref["st_shndx"]).data()
                    fields.append((pos,kind,literal))
                else:
                    assert kind == 9 and ref.name.endswith(suffix)
                    fields.append((pos,kind,ref.name))
            result.append((name,sec.data(),fields))
            name = fields[-1][2]
    return result

chain = extract(base["a"],name)
assert chain == extract(base["b"],name)
def negatives(data, expected):
    assert data == expected
    for j in range(len(data)):
        mutant = bytearray(data)
        mutant[j] ^= 1
        assert mutant != expected
    return len(data)

for index,(symbol,raw,fields) in enumerate(chain):
    va = links[slots[index]]
    end = n["ends"][va]
    assert end-va == len(raw)
    target = image.get(va,len(raw))
    print(symbol,hex(va),hex(end),"raw",raw.hex(),"refs",fields)
    placed = bytearray(raw)
    assert [(p,t) for p,t,_ in fields] == ([(10,2),(21,9)],[(14,9)],[(40,9)])[index]
    for pos,kind,ref in fields:
        if kind == 2:
            dest = 0x46e992
            assert len(ref) == 43
            print("literal",hex(dest),ref.hex(),"rejected",negatives(ref,image.get(dest,43)))
        else:
            dest = slots[index+1]
            assert dest != slots[index]
            assert struct.unpack_from("<i",target,pos)[0]+va+pos+4 == dest
        struct.pack_into("<i",placed,pos,dest-va-pos-4)
    print("placed",placed.hex(),"target",target.hex(),"raw equal",
          sum(x==y for x,y in zip(raw,target)),"placed equal",len(raw),
          "rejected",negatives(placed,target))
    ins = list(n["decoder"].disasm(target,va))
    assert ins[-1].address+ins[-1].size == end and ins[-1].mnemonic == "call"
    for i in ins:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    if index == 0:
        assert [i.mnemonic for i in ins] == ["push","mov","mov","lea","mov","call"]
        assert all(not {"rsi","esi"} & {i.reg_name(r) for r in i.regs_access()[0]}
                   for i in ins[:-1])
        assert ins[-2].op_str == "esi, 0x2b" and ins[2].op_str == "rdx, rdi"
    wrong = bytearray(placed)
    struct.pack_into("<i", wrong, pos, slots[index]-va-pos-4)
    assert wrong != target
    print("rejected replacement with incoming slot",hex(slots[index]))

for offset,location in [(908,n["first"]),(923,n["second"])]:
    for code in (n["placed"],n["body"]):
        start = n["va"]+offset
        load,call,trap = n["decoder"].disasm(bytes(code[offset:offset+15]),start)
        assert load.mnemonic == "lea" and load.op_str.startswith("rdi, ")
        assert load.address+load.size+load.disp == location
        assert call.mnemonic == "call" and call.address+call.size+call.disp == slots[0]
        assert trap.mnemonic == "ud2"
    print("dying_next",hex(start),n["body"][offset:offset+15].hex(),
          "location",hex(location),"slot",hex(slots[0]))

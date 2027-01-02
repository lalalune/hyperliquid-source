"""Compare four adjacent Body switches in three node FDEs and two ThinLTO sections."""
import struct
import sys
from hashlib import sha256
from pathlib import Path
from io import BytesIO

import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_IMM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("requires asserts")
node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115",digest)
ends = {r["start"]:r["end"] for r in fde_extents(node)[1]}
elf = ELFFile(BytesIO(node))
ptr = {s:a for s,k,a in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()) if k==8}
assert ptr[0x64e0408]==0x64f36a0 and ptr[0x64f36a0]==0x645ec98 and ptr[0x645ec98+64]==0x64f36a0
assert ptr[0x64e0418]==0x16896b0
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
literal = node[0x4457a2:0x4457a2+57]
assert literal[:1]==b"6" and literal[-2:]==b"\xc0\0"
print("0x4457a2",literal.hex())


def check(code,start,arms,refs):
    ins = list(md.disasm(code,start))
    assert ins[-1].address+ins[-1].size==start+len(code)
    pos = {i.address:n for n,i in enumerate(ins)}

    def dest(i):
        if refs is not None:
            off = i.address+(i.imm_offset if i.operands[0].type==X86_OP_IMM else i.disp_offset)
            return refs[off]
        if i.operands[0].type==X86_OP_IMM:
            return i.operands[0].imm
        m = i.operands[-1].mem
        assert m.base == X86_REG_RIP
        return i.address+i.size+m.disp

    assert len(arms)==16 and all(ip in pos for ip in arms)
    assert arms[8]+1 not in pos
    assert len(set(arms))==13 and arms[3]==arms[7] and arms[8]==arms[9] and arms[12]==arms[13]
    print("extent",hex(start),len(code),sha256(code).hexdigest())
    # Each xref is a RIP-relative base for a signed offset indexed by tag.
    found = {}
    for n,i in enumerate(ins):
        if i.mnemonic!="lea" or i.operands[1].mem.base!=X86_REG_RIP:
            continue
        if refs is not None and i.address+i.disp_offset not in refs:
            continue
        t = dest(i)
        if t not in bases:
            continue
        slot = bases.index(t)
        assert slot not in found
        found[slot] = i.address
        base = i.reg_name(i.operands[0].reg)
        assert ins[n-1].mnemonic=="mov" and ins[n-1].op_str.startswith("rax, qword ptr [")
        skip = int(ins[n+3].mnemonic=="mov")
        if skip:
            assert refs is not None and slot==3 and ins[n+3].op_str.startswith("r13, ")
        assert [(j.mnemonic,j.op_str) for j in [ins[n+1],ins[n+2],ins[n+3+skip]]]==[
            ("movsxd",f"rax, dword ptr [{base} + rax*4]"),("add",f"rax, {base}"),("jmp","rax")]
        print("load",slot,hex(i.address),hex(t),b"".join(x.bytes for x in ins[n-1:n+4+skip]).hex())
    assert len(found)==4
    pattern = []
    for ix,ip in enumerate(arms):
        n = pos[ip]
        seq = ins[n:n+4]
        sig = tuple(i.mnemonic for i in seq)
        print("arm",ix,hex(ip),b"".join(i.bytes for i in seq).hex()," ".join(sig))
        pattern.append(sig[:1] if sig[0]=="jmp" else sig[:2])
        if ix in (2,10,14):
            assert sig[:2]==("lea","call")
            callee = dest(seq[1])
            if refs is None:
                assert callee == 0x1799030
            else:
                assert "RecvStream13is_end_stream" in callee
        if ix in (8,9,12,13):
            assert seq[0].op_str.endswith(" + 8], 0")
    assert pattern[8]==("cmp","sete") and pattern[11]==("xor","mov")
    assert pattern[12]==("cmp","je") and pattern[15]==("cmp","je")
    # All arms of the third table join at the AL store.
    join = pos[arms[11]]+1
    assert ins[join].op_str.endswith(", al")
    for ix,skip in ((8,2),(10,4)):
        jump = ins[pos[arms[ix]]+skip]
        assert jump.mnemonic=="jmp" and jump.operands[0].imm==ins[join].address
    meta = dest(ins[pos[arms[10]]+2])
    if refs is None:
        assert meta==0x64e0408
    else:
        assert "poll_write10__CALLSITE" in meta
    end = next(n for n in range(join,join+42) if ins[n].mnemonic=="call")
    msg, = [i for i in ins[join:end] if i.mnemonic=="lea" and
            i.operands[1].mem.base==X86_REG_RIP and dest(i)==(literal if refs is not None else 0x4457a2)]
    call = dest(ins[end])
    if refs is None:
        assert call==0x5d004c0
    else:
        assert "dispatcher11get_default" in call
    print("join",hex(ins[join].address),hex(msg.address),hex(ins[end].address),meta,call)
    print("tail",code[ins[join].address-start:ins[end].address+ins[end].size-start].hex())
    return pattern


patterns = []
for f,tab in ((0x14ddb10,0x464da4),(0x16d05d0,0x47ccb8),(0x2b05410,0x60440c)):
    bases = list(range(tab,tab+64,16))
    data = node[tab:tab+64]
    assert not any(tab<=s<tab+64 for s in ptr)
    print("table",hex(tab),data.hex())
    arms = [bases[i//4]+v for i,v in enumerate(struct.unpack("<16i",data))]
    patterns.append(check(node[f-4096:ends[f]-4096],f,arms,None))
    shifted = [bases[i//4]+v for i,v in enumerate(struct.unpack("<16i",node[tab+4:tab+68]))]
    assert shifted[8]!=shifted[9]

directory = Path(sys.argv[1])/"release/deps"
obj, = [p for p in sorted(directory.glob("hl_hf_probe-*.hl_hf_probe.*rcgu.o"))
        if literal in p.read_bytes() and p.read_bytes().startswith(b"\x7fELF")]
print("object",obj.name,sha256(obj.read_bytes()).hexdigest())
e = ELFFile(BytesIO(obj.read_bytes()))
secs = list(e.iter_sections())
syms = e.get_section_by_name(".symtab")
for rel in secs:
    if not rel.name.startswith(".rela.rodata.") or "poll_catch" not in rel.name:
        continue
    print(rel.name,rel.num_relocations())
    if rel.num_relocations()!=16:
        assert rel.num_relocations()==8
        continue
    table = rel["sh_info"]
    assert secs[table].data()==bytes(64)
    code = e.get_section_by_name(rel.name.replace(".rela.rodata.",".text."))
    arms = []
    for i,r in enumerate(rel.iter_relocations()):
        sym = syms.get_symbol(r["r_info_sym"])
        assert r["r_info_type"]==2 and r["r_offset"]==4*i
        assert secs[sym["st_shndx"]].name==code.name
        arms.append(sym["st_value"] + r["r_addend"] - 4*(i%4))
    bases = [0,16,32,48]
    refs = {}
    for r in e.get_section_by_name(".rela"+code.name).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        ix = sym["st_shndx"]
        at = sym["st_value"] + r["r_addend"] + 4
        value = sym.name
        if ix==table:
            assert r["r_info_type"]==2
            value = at
        elif isinstance(ix,int) and secs[ix].name.startswith(".rodata") and secs[ix].data().startswith(literal,at):
            assert r["r_info_type"]==2
            value = literal
            print("literal",ix,at,secs[ix].data()[at:at+len(literal)].hex())
        refs[r["r_offset"]] = value
    print("pc32",*(hex(r["r_addend"]) for r in rel.iter_relocations()))
    patterns.append(check(code.data(),0,arms,refs))
assert len(patterns)==5 and all(p==patterns[0] for p in patterns)
print("pattern",patterns[0])
print("three node tables, two object sections, 16 ordered arm signatures each")
print("controls passed: one-byte interior, shifted table, eight-entry exclusion")

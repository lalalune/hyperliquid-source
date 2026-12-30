"""MIT. Extend the active signer archive comparison through the two local drops."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import capstone

here = Path(__file__).resolve().parent
previous = here.parent / 'signer-error-dispatch'
with contextlib.redirect_stdout(io.StringIO()) as replay:
    v = runpy.run_path(str(previous/'check.py'))
assert replay.getvalue() == (previous/'offline.log').read_text(encoding="utf-8")
print('RE-008 #3928 Linux x86-64 node #115', v['old']['DIGEST'])
node = v['node']
ranges = v['ranges']
ranges.update(io_error=(0x36db3e0,206), nested=(0x36dfe60,226))
print(node.fdes())
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True

def dest(raw,base,pos):
    return base+pos+4+struct.unpack_from('<i',raw,pos)[0]

def changed(raw,i):
    bad = bytearray(raw)
    bad[i] ^= 1
    return bad

parent = v['body'](v['names'][3])
origin = ranges['drop'][0]
text = node.read(*ranges['drop'])
for label,edges,fields,fragment in (
    ('io_error',[309,390,453],[104,131,178,194,202],'std..io..error..Error'),
    ('nested',[498,768],[101,169,214,222],'node115_error_drop..tm..T')):
    start,length = ranges[label]
    refs = [r for r in parent[1] if fragment in r[3]]
    assert [r[0] for r in refs]==edges
    symbol, = {r[3] for r in refs}
    code,rs,elf,section = v['body'](symbol)
    assert elf is parent[2] and section=='.text.'+symbol
    assert v['defs'][symbol][0][1]['st_info']['bind']=='STB_LOCAL'
    for pos,k,a,_ in refs:
        assert (k,a)==(4,-4) and text[pos-1]==parent[0][pos-1]==(0xe8 if pos==453 else 0xe9)
        assert dest(text,origin,pos)==start!=dest(changed(text,pos),origin,pos)
        print(hex(origin+pos-1),text[pos-1:pos+4].hex(),symbol,hex(start))
    target = node.read(start,length)
    assert [r[0] for r in rs]==fields
    mask = {i for pos in fields for i in range(pos,pos+4)}
    def equal(raw):
        return len(raw)==length and all(raw[i]==target[i] for i in range(length) if i not in mask)
    assert equal(code) and not equal(code[:-1])
    assert all(not equal(changed(code,i)) for i in range(length) if i not in mask)
    print(label,hex(start),length,'raw',sum(a==b for a,b in zip(code,target)),
          'outside RELA',length-len(mask))
    print('target',v['sha'](target),target.hex())
    print('compiled',v['sha'](code),code.hex())
    ins = list(md.disasm(target,start))
    assert sum(i.size for i in ins)==length
    for i in ins:
        if i.mnemonic in ('call','jmp'):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    for pos,kind,add,name in rs:
        if pos==fields[-1]:
            assert (kind,add,name)==(4,-4,'_Unwind_Resume')
            address = 0x63f0a50
        else:
            assert (kind,add,name)==(9,-4,'_rjem_sdallocx')
            address = 0x64df4a0
        assert dest(target,start,pos)==address!=dest(changed(target,pos),start,pos)
        print(pos,kind,add,name,hex(address))
assert node.relative(0x64df4a0)==0x635de30
plt = node.read(0x63f0a50,6)
assert plt[:2]==b'\xff\x25' and dest(plt,0x63f0a50,2)==0x64ee178
rel = node.elf.get_section_by_name('.rela.plt')
slot, = [r for r in rel.iter_relocations() if r['r_offset']==0x64ee178]
assert slot['r_info_type']==7 and slot['r_addend']==0
assert node.elf.get_section(rel['sh_link']).get_symbol(slot['r_info_sym']).name=='_Unwind_Resume'
print('RELATIVE 0x64df4a0 -> 0x635de30, PLT 0x63f0a50',plt.hex(),'-> 0x64ee178 JUMP_SLOT _Unwind_Resume')
print('PASS two local callees, four parent tail jumps and one call, nine outgoing fields')

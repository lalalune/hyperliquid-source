# SPDX-License-Identifier: MIT
"""Compare the reserve and small sort reached by the wide ballot projection."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

with contextlib.redirect_stdout(io.StringIO()):
    wide = runpy.run_path(str(Path(__file__).parent.parent/'quorum-wide-iterator/check.py'))
ctx = wide['ctx']
read, elf, refs = (wide[k] for k in ('read','elf','refs'))
resolve, edge, compare, call = (wide[k] for k in ('resolve','edge','compare','call'))
collector, vector = wide['collector'], wide['vector']
print('RE-008 #3926 Linux x86-64',ctx['digest'])
reserve = resolve(edge(vector,828,'do_reserve_and_handle'))
small = resolve(edge(collector,222,'insertion_sort_shift_left'))
assert small[1].name != '.text.'+edge(collector,222,'insertion_sort_shift_left')
assert 'insertion_sort_shift_left' in small[1].name
call(0x22be2d5,0x231e050)
call(0x22be3ce,0x26c8910)
call(0x231e0af,0x231dc90)
compare(reserve,0x231e050,142,[(19,9,'handle_error',0x64df498),
                               (96,4,'finish_grow',0x231dc90),
                               (138,9,'handle_error',0x64df498)])
compare(small,0x26c8910,238,[(62,9,'memcmp',0x64dfb50)])
grow = resolve(edge(reserve,96,'finish_grow'))
assert grow[1].data_size == 359
wide['frame'](0x231dc90,233)
slots = {0x64df498:(8,'',0x141e264),0x64dfb50:(6,'memcmp',0),0x64e4df8:(8,'',0x4f3cef0)}
dyn = elf.get_section_by_name('.dynsym')
seen = []
for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
    addr = r['r_offset']
    if addr in slots:
        actual = r['r_info_type'], dyn.get_symbol(r['r_info_sym']).name, r['r_addend']
        assert actual == slots[addr] and read(addr,8)==bytes(8)
        print('dynamic',hex(addr),actual,struct.pack('<QQq',addr,r['r_info'],r['r_addend']).hex())
        seen.append(addr)
assert sorted(seen)==sorted(slots)
assert any(off==244 and t==9 and 'driftsort_main' in name and a==-4
           for off,t,name,a in refs(collector[0],collector[1].name))
assert read(0x22be3f5,6)==b'\xff\x15'+struct.pack('<i',0x64e4df8-0x22be3fb)
md = Cs(CS_ARCH_X86,CS_MODE_64)
md.detail = True


def route(data,base,reg,entry,split,short,long,join):
    ins = {i.address:i for i in md.disasm(data,base)}
    for at,mnemonic,dest in [(entry,'jne',split),(split,'jae',long)]:
        cmp = ins[at]
        branch = ins[at+cmp.size]
        assert cmp.mnemonic=='cmp' and cmp.reg_name(cmp.operands[0].reg)==reg
        assert branch.mnemonic==mnemonic and branch.operands[0].imm==dest
        print(hex(at),cmp.op_str,branch.mnemonic,branch.op_str,(cmp.bytes+branch.bytes).hex())
    assert entry+ins[entry].size+ins[entry+ins[entry].size].size==join
    for start,site in [(split+6,short),(long,long+11)]:
        while start<site:
            assert ins[start].mnemonic in ('mov','movaps','movups','lea')
            start += ins[start].size
        assert start==site and ins[site].mnemonic=='call'
        j = ins[site+ins[site].size]
        assert j.mnemonic=='jmp' and j.operands[0].imm==join
        print('rejoin',hex(site),hex(join),j.bytes.hex())
    return [0 if n==ins[entry].operands[1].imm else 1 if n<ins[split].operands[1].imm else 2
            for n in (1,2,19,20,21,22,2**64-1)]


target = read(0x22bdfa0,1177)
source = collector[1].data()
args = (0x22bdfa0,'r14',0x22be2f9,0x22be3b8,0x22be3ce,0x22be3ea,0x22be303)
expected = route(target,*args)
assert expected == route(source,0,'r15',0x56,0xc7,0xdd,0xe7,0x5c) == [0,1,1,1,2,2,2]
changed = bytearray(target)
changed[0x22be3bb-args[0]] -= 1
assert route(bytes(changed),*args)!=expected
print('nonempty routes',expected,'rejected threshold 20')

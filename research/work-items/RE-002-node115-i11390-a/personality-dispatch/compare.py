"""Resolve the libstd closure/shim pairs by their personality dispatch slots."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import iter_unpack

base = Path(__file__).resolve().parent.parent/'sysroot-import-frames'
with redirect_stdout(StringIO()) as log:
    env = run_path(str(base/'compare.py'))
require, digest, record, word, delta, compare = (
    env[k] for k in ('require','digest','record','word','delta','compare'))
elf, node, slots, frames, bias, sections, syms, refs, buf, rel = (
    env[k] for k in 'elf node slots frames bias sections syms refs buf rel'.split())
require(log.getvalue() == (base/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',digest(node),'baseline',digest(log.getvalue().encode()))
print('libstd object',digest(env['data']))
writers = {}
for addr, info, add in iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()):
    if 0x64c3a88 <= addr < 0x64c3ae8:
        require(info == 8 and addr not in writers)
        writers[addr] = add


def symbol(r):
    return syms.get_symbol(r['r_info_sym'])


def section(r):
    require(symbol(r)['st_value'] == 0)
    return symbol(r)['st_shndx']


def body(pc):
    return node[pc-bias:frames[pc]['end']-bias]


def wrapper(idx, pc, name):
    (off,) = [p-8 for p,r in refs.items() if symbol(r)['st_shndx']==idx]
    r = refs[off+8]
    require(section(r)==idx and r['r_info_type']==2 and r['r_addend']==0)
    s = record(buf,off)
    f = frames[pc]
    a,b = f['fde'],f['cie']
    code = sections[idx].data()
    require(not f['lsda'] and word(s,12)==len(code) and s[8:12]==bytes(4))
    x, = rel[idx].iter_relocations()
    k = x['r_offset']
    require(x['r_info_type']==9 and x['r_addend']==-4 and symbol(x).name==name)
    slot, = slots[name]
    require(code[k-2:k+4]==b'\xff\x25'+bytes(4) and k+4==len(code))
    placed = code[:k]+delta(slot-pc-k-4)
    actual = body(pc)
    compare(actual,placed,[0,k-1,k])
    require(code[:k]+delta(slot+8-pc-k-4)!=actual)
    compare(record(node,b),record(buf,off+4-word(s,4)),[16])
    t = record(node,a)
    compare(t,s[:4]+delta(a+4-b)+delta(pc-a-8)+s[12:],[0,4,8,12,16,17])
    print('BODY',hex(pc),hex(f['end']),sections[idx].name,code.hex(),actual.hex(),
          digest(actual),'raw',sum(x==y for x,y in zip(code,actual)),name,hex(slot),hex(pc+k))
    print('FDE',hex(off),hex(a),hex(b),s.hex(),t.hex(),digest(t))
    return idx


def dispatch():
    pc = 0x5cad7b0
    caller = body(pc)
    require(digest(caller)=='fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677')
    src, = [i for i,s in enumerate(sections) if s.name=='.text.rust_eh_personality']
    edges = {r['r_offset']:r for r in rel[src].iter_relocations()}
    data = elf.get_section_by_name('.data.rel.ro')
    compare(caller[0xe6:0xe9],sections[src].data()[0xe6:0xe9],[2])
    require(caller[0xe6:0xe9]==bytes.fromhex('ff5028') and caller[0xbf:0xc1]==bytes.fromhex('eb25'))
    print('CALLER',hex(pc),hex(frames[pc]['end']),hex(pc+0xb4),caller[0xb4:0xe9].hex())
    seen = set()
    for k,addr,shim,closure,name in [
            (0xbb,0x64c3a88,0x5c824f0,0x5c81930,'_Unwind_GetTextRelBase'),
            (0xe2,0x64c3ab8,0x5c82500,0x5c81940,'_Unwind_GetDataRelBase')]:
        r = edges[k]
        require(r['r_info_type']==2 and r['r_addend']==-4)
        idx = section(r)
        compare(caller[k-3:k+4],bytes.fromhex('488d05')+delta(addr-pc-k-4),[0,3])
        start = addr-data['sh_addr']
        table = sections[idx].data()
        require(len(table)==48 and table==bytes(8)+(8).to_bytes(8,'little')*2+bytes(24))
        compare(data.data()[start:start+48],table,[0,8,16,24,32,40])
        print('TABLE',hex(pc+k),hex(addr),sections[idx].name,table.hex())
        mapping = {}
        for x in rel[idx].iter_relocations():
            j = x['r_offset']
            require(x['r_info_type']==1 and x['r_addend']==0 and j not in mapping)
            mapping[j] = section(x)
            print('RELATIVE',hex(addr+j),hex(writers[addr+j]),sections[mapping[j]].name)
        require(sorted(mapping)==[24,32,40] and mapping[32]==mapping[40]!=mapping[24])
        require('call_once6vtable' in sections[mapping[24]].name)
        require('call_once' not in sections[mapping[40]].name)
        require([writers[addr+j] for j in (24,32,40)]==[shim,closure,closure])
        require([writers[addr+j] for j in (24,32,40)]!=[closure,shim,shim])
        for j,target in [(24,shim),(40,closure)]:
            seen.add(wrapper(mapping[j],target,name))
    require(len(writers)==6 and len(seen)==4)
    print('PASS four 12-byte bodies, four 20-byte frames, six writers, swapped roles, adjacent GOT and byte mutations rejected')


if __name__=='__main__':
    dispatch()

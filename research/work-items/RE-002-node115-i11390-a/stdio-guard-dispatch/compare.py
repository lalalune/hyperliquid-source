"""Differentiate the two TLS census hits by the write_str adapter."""
import json
from runpy import run_path
from pathlib import Path
from struct import iter_unpack

root = Path(__file__).resolve().parent.parent
ctx = run_path(str(root/'personality-dispatch/compare.py'))
require, digest, record, word, delta, compare, wrapper, body, symbol, section = (
    ctx[k] for k in 'require digest record word delta compare wrapper body symbol section'.split())
elf, node, slots, frames, sections, refs, buf, rel = (
    ctx[k] for k in 'elf node slots frames sections refs buf rel'.split())
base = root.parent/'RE-002-node115-rust-tls-runtime-census'
blob = (base/'bodies.bin').read_bytes()
rows = json.loads((base/'census.json').read_bytes())['records']
print('TLS census blob',digest(blob))
writers = {a:v for a,i,v in iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()) if i==8}
plt = elf.get_section_by_name('.plt')
off = 0x63f0a50-plt['sh_addr']
jump = plt.data()[off:off+6]
dyn = elf.get_section_by_name('.dynsym')
slot, = [a for a,i,v in iter_unpack('<QQq',elf.get_section_by_name('.rela.plt').data())
         if i & 0xffffffff == 7 and v==0 and dyn.get_symbol(i>>32).name=='_Unwind_Resume']
compare(jump,bytes.fromhex('ff25')+delta(slot-0x63f0a56),[0,2])
print('PLT _Unwind_Resume 0x63f0a50',jump.hex(),hex(slot))
guard = 0x5c74d00
other = 0x163abc0
g = section(refs[0x5b4])
require('ReentrantLockGuard' in sections[g].name)
wrapper(g,guard,'syscall')
require(body(other)==sections[g].data()[:-4]+delta(slots['syscall'][0]-other-53))
print('NEGATIVE alternate hit',hex(other),body(other).hex())


def adapter(table, idx, stream):
    slot, = [x for x in rel[idx].iter_relocations() if x['r_offset']==24]
    require(slot['r_info_type']==1 and slot['r_addend']==0)
    method = section(slot)
    require(stream+'Lock' in sections[method].name and 'write_str' in sections[method].name)
    raw = sections[method].data()
    pc = writers[table+24]
    t = body(pc)
    require(len(t)==len(raw))
    fields = set()
    for x in rel[method].iter_relocations():
        k = x['r_offset']
        require(x['r_info_type'] in (2,4,9) and x['r_addend']==-4 and raw[k:k+4]==bytes(4))
        fields.update(range(k,k+4))
    keep = [k for k in range(len(t)) if k not in fields]
    compare(bytes(t[k] for k in keep),bytes(raw[k] for k in keep),[0,-1])
    alt = writers[(0x64c2e60+0x64c2e90-table)+24]
    require(len(body(alt))!=len(raw))
    print('ADAPTER',hex(table),hex(pc),sections[method].name,len(keep),'mask',sorted(fields),raw.hex(),t.hex())


def metadata(idx, pc, code, candidate):
    pos, = [k for k,x in refs.items() if symbol(x)['st_shndx']==idx]
    f = frames[pc]
    a,b,l = f['fde'],f['cie'],f['lsda']
    s = record(buf,pos-8)
    require(word(s,12)==len(code) and s[38]==3 and s[16]==4)
    skip = len(code)-len(body(pc))
    require(skip==15 and code[189:]==candidate[174:])
    pred = (s[:4]+delta(a+4-b)+delta(pc-a-8)+delta(len(code)-skip)+s[16:17]+
            delta(l-a-17)+s[21:39]+(int.from_bytes(s[39:41],'little')-skip).to_bytes(2,'little')+s[41:])
    compare(record(node,a),pred,[4,8,12,17,39])
    print('FRAME',hex(pos-8),hex(a),hex(b),s.hex(),pred.hex())
    r = refs[pos+9]
    require(r['r_info_type']==2 and r['r_addend']==0)
    raw = sections[section(r)].data()
    require(raw[:5]==bytes.fromhex('ff9b2d0127') and len(raw)==52)
    table = bytearray(raw)
    cursor = 5
    for _ in range(7):
        vals = []
        for col in range(4):
            n = raw[cursor]
            width = 1+(n>=128)
            if width==2:
                require(raw[cursor+1]<128)
                n = n-128+128*raw[cursor+1]
            if col in (0,2) and n:
                require(width==2 and n-skip>=128)
                n -= skip
                table[cursor:cursor+2] = bytes([128+n%128,n//128])
            cursor += width
            vals.append(n)
        start,size,pad,action = vals
        require(start+size<=len(body(pc)) and pad<len(body(pc)))
        print('SITE',hex(pc+start),size,hex(pc+pad) if pad else '-',action)
    require(cursor==44)
    compare(node[l:l+len(raw)],table,[5,8,43,47])
    print('LSDA',hex(l),raw.hex(),table.hex())


for pc,stream,table in [(0x5caaba0,'Stdout',0x64c2e90),(0x5cab980,'Stderr',0x64c2e60)]:
    row, = [r for r in rows if r['start']==pc]
    t = body(pc)
    start = row['source_offset']
    candidate = blob[start:start+len(t)]
    require(digest(candidate)==row['source_body_sha256']=='b2d3c3ffefbbff66f994bc352e47ab918ae9e742a8e1fb0d6123008e432685e4')
    require(digest(t)==row['target_body_sha256'] and len(t)==442)
    idx, = [i for i,s in enumerate(sections) if s.name.startswith('.text.') and
            s.name[6:] in row['candidate_symbols'] and stream in s.name]
    code = sections[idx].data()
    edges = {x['r_offset']-15:x for x in rel[idx].iter_relocations() if x['r_offset']>=189}
    adapter(table,section(edges[174]),stream)
    print('CALLER',hex(pc),hex(frames[pc]['end']),sections[idx].name,candidate.hex(),t.hex())
    # Test common placements learned from the other caller, never copy its code.
    peer = 0x5caaba0+0x5cab980-pc
    fixed = {174:table,372:slots['syscall'][0],389:guard,424:guard,397:0x63f0a50,432:0x63f0a50}
    placed = bytearray(candidate)
    require(candidate[27:34]==bytes.fromhex('488b0d00000000'))
    require(row['relocations'][0]['relaxation']=='gottpoff-ie-le')
    placed[27:34] = bytes.fromhex('48c7c1')+delta(-1056)
    for field in row['relocations'][1:]:
        k = field['offset']
        require(field['width']==4 and field['addend']==-4 and candidate[k:k+4]==bytes(4))
        if k in edges:
            x = edges[k]
            require(x['r_info_type']==field['kind'] and x['r_addend']==-4)
        if k in (397,432):
            require(symbol(edges[k]).name=='_Unwind_Resume' and candidate[k-1]==0xe8)
        if k in (389,424):
            require(section(edges[k])==g and candidate[k-1]==0xe8 and field['kind']==4)
            require(delta(other-pc-k-4)!=t[k:k+4])
        addr = fixed.get(k,peer+k+4+int.from_bytes(body(peer)[k:k+4],'little',signed=True))
        placed[k:k+4] = delta(addr-pc-k-4)
        print('FIELD',k,field['kind'],hex(addr),'fixed' if k in fixed else 'peer')
    compare(t,placed,[0,28,174,389,424,441])
    require(sum(x==y for x,y in zip(t,candidate))==369)
    metadata(idx,pc,code,candidate)
print('PASS guard 53/53, four direct calls, two adapter selections, conditional callers 884/884, caller frames 96/96 and LSDA 104/104')

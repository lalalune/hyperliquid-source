"""Static #115 BOLE guard and caller comparisons for RE-001 #3929."""
from pathlib import Path
import importlib.util
import io
import json
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-bole-delta'
PREFIX = 'node115-l1-bole-delta-'
A = 0x36945b0
E = 0x36a0040
SEARCH = 0x455b7b0
SLOT = 0x64e7838
CALLERS = (0x2bb52a0, 0x2bb7270, 0x2bb98a0, 0x2c62820, 0x369be70,
           0x548ebd0, 0x5491190, 0x55defd0, 0x55e16d0)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, BASE/path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load('legs', 'RE-010-node115-exchange-three-bodies/verify.py')
from fde_extents import eh_frame_records
from byte_progress import digest

DIV = (9, -4, 0x64dfaf8, 0x63efec0, '__udivti3')
FIND = (4, -4, SEARCH, None, 'binary_search_by')
REPORT = (9, -4, 0x64e4ea8, 0x4524e40, '6report17h')
LOCATION = (2, -4, 0x6487478, None, 'qtys/impl_wei.rs')
v.BODIES['guard'] = (A, 0x369491c, '11check_delta17h', {
    0xd0: FIND, 0x159: DIV, 0x252: FIND, 0x2c7: DIV, 0x341: (9,-4,0x64e7830,E,'6equity17h')})
v.BODIES['reserve'] = (E, 0x36a01f9, '6equity17h', {
    0x39: DIV, 0xa1: DIV, **dict.fromkeys((0xf4,0x123,0x178,0x19d), LOCATION),
    **dict.fromkeys((0xff,0x12e,0x180,0x1a5), REPORT)})


def read(im, a, n):
    i = im.offset(a)
    return im.blob[i:i+n]


def frame(im, obj):
    elf = ELFFile(io.BytesIO(obj))
    table = elf.get_section_by_name('.symtab')
    sym, = [s for s in table.iter_symbols() if '11check_delta17h' in s.name]
    assert sym['st_info']['type']=='STT_FUNC' and sym['st_size']==876 and sym['st_value']==0
    rel, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if table.get_symbol(r['r_info_sym'])['st_shndx']==sym['st_shndx']]
    assert (rel['r_info_type'],rel['r_addend'])==(2,0)
    data = elf.get_section_by_name('.eh_frame').data()
    pos = rel['r_offset']-8
    size,back,pc,length = struct.unpack_from('<4I',data,pos)
    assert (size,pc,length)==(72,0,876)
    cie = pos+4-back
    row, = [r for r in eh_frame_records(im.blob)[1] if r['start']==A]
    assert row['lsda'] is None and data[cie:cie+24]==read(im,row['cie'],24)
    f = row['fde']
    placed = bytearray(data[pos:pos+76])
    struct.pack_into('<Ii',placed,4,f+4-row['cie'],A-f-8)
    assert placed==read(im,f,76)
    print('unwind',hex(row['cie']),hex(f),'24+76')
    return dict(row, cie_hex=data[cie:cie+24].hex(), source=data[pos:pos+76].hex(), placed=placed.hex())


# Equity output at +8, copy to a local word, reload for the guard.
# The 0x2bb52a0 call adjusts RSP by eight just before its reload.
COPIES = {
    0x2bb52a0: (0x2bb589a,0x2bb58a2,0x2bb6439),
    0x2bb7270: (0x2bb8878,0x2bb8892,0x2bb8c98),
    0x2bb98a0: (0x2bb9a1b,0x2bb9a27,0x2bba00c),
    0x2c62820: (0x2c63da6,0x2c63dae,0x2c64262),
    0x369be70: (0x369c2b7,0x369c2cd,0x369caaa),
    0x548ebd0: (0x548ed42,0x548ed50,0x548f30c),
    0x5491190: (0x549184a,0x5491852,0x5491ca0),
    0x55defd0: (0x55e09c0,0x55e09c8,0x55e0e66),
    0x55e16d0: (0x55e2c96,0x55e2c9e,0x55e3162),
}


def equity_path(p, ins, lookup, pre, post):
    from capstone.x86 import X86_REG_RSP, X86_REG_RDX, X86_OP_MEM, X86_OP_IMM
    from collections import deque
    load,store,reload = COPIES[p]
    a,b,c = (lookup[x] for x in COPIES[p])
    src,dst,last = (ins[k] for k in (a,b,c))
    assert all(x.mnemonic=='mov' for x in (src,dst,last))
    for op in (src.operands[1],dst.operands[0],last.operands[1]):
        assert op.type==X86_OP_MEM and op.size==8 and op.mem.base==X86_REG_RSP and not op.mem.index
    assert src.operands[0].reg==dst.operands[1].reg and last.operands[0].reg==X86_REG_RDX
    assert not any(src.operands[0].reg in x.regs_access()[1] for x in ins[a+1:b])
    assert not any(X86_REG_RDX in x.regs_access()[1] or x.mnemonic=='call'
                   for x in ins[c+1:lookup[post]])
    test = ins[lookup[pre]+1]
    assert test.mnemonic=='cmp' and test.op_str==f'byte ptr [rsp + {src.disp-8:#x}], 1'
    # Require one direct-branch path, with no explicit writes over the
    # saved word. Calls fall through. No alias or path feasibility claim.
    todo = deque([(lookup[pre]+1,0,0,0)])
    seen = set()
    while todo:
        i,step,depth,count = todo.popleft()
        if (i,step,depth) in seen or not 0<=i<len(ins) or abs(depth)>128:
            continue
        seen.add((i,step,depth))
        x = ins[i]
        if x.address==post:
            if step==3:
                return dict(load=load,store=store,reload=reload,output=src.disp-8,
                            saved=dst.disp,reloaded=last.disp,path_length=count)
            continue
        if step==2:
            if i==c:
                assert last.disp-depth==dst.disp
                step=3
            elif any(op.type==X86_OP_MEM and op.mem.base==X86_REG_RSP and
                     op.access & capstone.CS_AC_WRITE and op.mem.disp-depth<dst.disp+8 and
                     op.mem.disp-depth+op.size>dst.disp for op in x.operands):
                continue
        elif step==0 and i==a:
            step=1
        elif step==1 and i==b:
            step=2
        if x.mnemonic=='push':
            depth+=8
        elif x.mnemonic=='pop':
            depth-=8
        elif x.mnemonic in ('sub','add') and x.op_str.startswith('rsp, '):
            depth+=x.operands[1].imm*(1 if x.mnemonic=='sub' else -1)
        if x.mnemonic.startswith('j') and x.operands[0].type==X86_OP_IMM:
            todo.append((lookup[x.operands[0].imm],step,depth,count+1))
        if x.mnemonic not in ('ret','jmp','ud2'):
            todo.append((i+1,step,depth,count+1))
    raise AssertionError(hex(p))


def peers(im, relative):
    # Find FF 15 / FF 25 candidates, then require actual instruction boundaries.
    assert [s for s,p in relative.items() if p==A]==[SLOT]
    start, text = im.text_bytes()
    sites = {}
    for m in re.finditer(rb'\xff[\x15\x25]',text):
        i = m.start()
        slot = start+i+6+struct.unpack_from('<i',text,i+2)[0]
        if slot in (SLOT,0x64e7830):
            p,end = im.fde(start+i)
            assert (p,slot) not in sites
            sites[p,slot] = start+i
    assert set(sites)=={(p,s) for p in CALLERS for s in (SLOT,0x64e7830)} | {(A,0x64e7830)}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    rows = []
    for p in CALLERS:
        end = im.exact_fde(p)[1]
        body = read(im,p,end-p)
        ins = list(md.disasm(body,p))
        assert ins[-1].address+ins[-1].size==end
        lookup = {x.address:i for i,x in enumerate(ins)}
        pre,post = sites[p,0x64e7830],sites[p,SLOT]
        assert pre<post
        for site,slot in ((pre,0x64e7830),(post,SLOT)):
            x = ins[lookup[site]]
            assert x.mnemonic=='call' and x.size==6 and x.address+6+x.disp==slot
        j = lookup[post]
        guard, = [x for x in ins[j+1:j+5] if x.mnemonic=='cmp' and x.op_str.endswith(', 0x11')]
        branch, = [x for x in ins[j+1:j+6] if x.mnemonic=='jne']
        assert guard.address<branch.address and int(branch.op_str,16) in lookup
        # The comparison may use a saved copy of AL or a spill.
        if guard.op_str == 'cl, 0x11':
            assert ins[j+1].op_str == 'ecx, eax'
        elif guard.op_str == 'byte ptr [rsp + 0x10], 0x11':
            assert ins[j+1].op_str == 'dword ptr [rsp + 0x10], eax'
        else:
            assert guard.op_str == 'al, 0x11'
        locations = []
        for x in ins:
            if x.mnemonic=='lea' and 'rip' in x.op_str:
                s = x.address+x.size+x.disp
                if s in relative and read(im,relative[s],25)==b'l1/src/bole/user_state.rs':
                    assert im.location(s,relative)==('l1/src/bole/user_state.rs',239,44)
                    locations.append([x.address,s])
        assert bool(locations)==(p!=0x369be70)
        if not locations:
            assert [x.op_str for x in ins[j-16:j] if x.mnemonic=='mov' and
                    x.op_str in ('r8d, 1','r9d, 1')]==['r8d, 1','r9d, 1']
        flow = equity_path(p,ins,lookup,pre,post)
        rows.append(dict(start=p,end=end,sha256=digest(body),equity=pre,delta=post,flow=flow,
                         tag=guard.address,branch=branch.address,locations=locations,
                         sequence=body[post-p:branch.address+branch.size-p].hex()))
        print('caller',*map(hex,(p,end,pre,post,guard.address)),len(locations),flow["path_length"])
    assert len({r['sha256'] for r in rows})==9
    assert sum(r['end']-r['start'] for r in rows)==54536
    return rows


def save(name,data):
    path = HERE/name
    if '--write' in sys.argv:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(name,digest(data))


def main(left,right):
    assert left.resolve()!=right.resolve()
    im = v.load_image(expected=v.TARGET)
    rel = im.relative()
    print(v.TARGET)
    assert im.location(0x6487478,rel)==('l1/src/qtys/impl_wei.rs',6,1)
    callers = peers(im,rel)
    def obj(key):
        file = key+'.o'
        data = (left/file).read_bytes()
        assert data==(right/file).read_bytes()
        return data
    guard = obj('guard')
    frames = frame(im,guard)
    binary = ELFFile(io.BytesIO(guard))
    search, = [s for s in binary.get_section_by_name('.symtab').iter_symbols()
               if 'binary_search_by' in s.name and s['st_info']['type']=='STT_FUNC']
    search_body = binary.get_section(search['st_shndx']).data()
    assert im.exact_fde(SEARCH)==(SEARCH,SEARCH+284)
    assert search['st_size']==len(search_body)==284 and search_body==read(im,SEARCH,284)
    print('search',hex(SEARCH),284,digest(search_body))
    records = []
    for key in ('guard','reserve'):
        a,b,marker,fields = v.BODIES[key]
        assert im.exact_fde(a)==(a,b)
        body,ops = v.function([obj(key)],marker)
        linked = read(im,a,b-a)
        bindings,masks,metrics = v.bind(key,body,ops,linked,im,rel)
        assert _strict_all(im.exact_fde(value or target)[0]==(value or target)
                   for kind,_,target,value,_ in fields.values() if kind!=2)
        placed = bytearray(body)
        for i,(_,_,target,_,_) in fields.items():
            assert body[i:i+4]==bytes(4)
            struct.pack_into('<i',placed,i,target-a-i-4)
        assert placed==linked
        row = dict(start=a,end=b,body=body.hex(),target_body_sha256=digest(linked),
                   placed=placed.hex(),comparison=metrics,relocations=masks,bindings=bindings,
                   symbols=[op[3] for op in ops])
        if key=='guard':
            code = body
            row.update(source_offset=0,source_body_sha256=digest(body))
            assert ops[0][3]==ops[2][3]=='.text.'+search.name
            row['controls'] = v.controls(key,body,ops,linked,im,rel)
            for bad in (body[:-1],body+b'\0'):
                assert v.rejected(key,bad,ops,linked,im,rel)=='extent'
            print(row['controls'])
        else:
            assert records[0]['symbols'][-1] in [s.name for s in
                ELFFile(io.BytesIO(obj(key))).get_section_by_name('.symtab').iter_symbols()
                if s['st_info']['type']=='STT_FUNC' and s['st_size']==441]
        print(key,len(body),metrics['raw_equal_bytes'],metrics['equal_non_relocation_bytes'])
        records.append(row)
    separate,ops = v.function([obj('separate')],'6equity17h')
    assert v.rejected('reserve',separate,ops,read(im,E,441),im,rel)=='instruction mismatch'
    offsets = [i for i,(x,y) in enumerate(zip(body,separate,strict=True)) if x!=y]
    assert len(offsets)==30
    print('separate',len(separate),len(offsets))
    negatives = {'separate':dict(body=separate.hex(),diffs=offsets)}
    for k in ('reverse','strict','floor','reversed_cmp'):
        body,ops = v.function([obj(k)],'11check_delta17h')
        reason = v.rejected('guard',body,ops,read(im,A,876),im,rel)
        diffs = [i for i,(x,y) in enumerate(zip(code,body)) if x!=y] if len(body)==876 else None
        negatives[k] = dict(body=body.hex(),reason=reason,diffs=diffs)
        print(k,len(body),reason,diffs)
    path = PACKET+'/windows.json'
    w = dict(id=PREFIX+'36945b0',component='exchange',target='node115',
             label='BOLE before/after position direction and reserve equity check (0x36945b0)',
             start=A,end=A+876,target_body_sha256=records[0]['target_body_sha256'],
             boundary_basis='Full .eh_frame FDE and STT_FUNC, nine GOT callers, placed CIE and FDE',
             source_kind='Rust 1.95.0 release layout probe with L1Map and reserve projection',
             source=dict(path=PACKET+'/bodies.bin',offset=0,length=876,encoding='binary',body_sha256=digest(code)),
             evidence=path,relocations=dict(path=path,pointer=['records',0,'relocations']))
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET),records=records,
               windows=[w],unwind=frames,callers=callers,controls=negatives,search=digest(search_body))
    save('bodies.bin',code)
    save('windows.json',(json.dumps(doc,indent=1)+'\n').encode())


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        assert HERE==Path(PACKET).resolve()
        reg = load('registration','RE-006-node115-orderbook-fde-rebuild/register.py')
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/fp-exchange.json'
        reg.PINNED = ('README.md','check.py','guard.rs','reserve.rs','build.sh','windows.json','bodies.bin')
        reg.main()

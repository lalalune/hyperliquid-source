"""Static exchange account classes and valuation groups, RE-001 #3929."""
from collections import Counter
from pathlib import Path
import io
import json
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-bole-value'
PREFIX = 'node115-l1-bole-value-'
sys.path.insert(0,str(BASE/'RE-010-node115-exchange-three-bodies'))
import verify as v
from fde_extents import eh_frame_records

# (length, expected E8 counts by start) in ELF VA coordinates.
GROUPS = [
    (86,{0x2bbbb40:1,0x5493020:2}),
    (2387,{0x2bbc750:9,0x5494720:14}),
    (1247,{0x2bb2ec0:2,0x547d430:2,0x547d910:2}),
    (3191,{0x2bba100:4,0x548f430:5}),
    (2989,{0x2bbbba0:3,0x5493080:3}),
    (2794,{0x2bbd0b0:3,0x5493c30:3}),
]
CLASS,VALUE,SPOT,AMOUNT,PAIR,SINGLE = [list(g) for _,g in GROUPS]
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True


def read(im,a,n):
    i = im.offset(a)
    return im.blob[i:i+n]


def decode(raw,a):
    ins = list(md.disasm(raw,a))
    if not (sum(x.size for x in ins)==len(raw)):
        raise AssertionError()
    return ins


def incoming(im):
    expected = {k:n for _,g in GROUPS for k,n in g.items()}
    if not (not set(expected).intersection(im.relative().values())):
        raise AssertionError()
    a,text = im.text_bytes()
    rows = []
    for m in re.finditer(rb'[\xe8\xe9]',text[:-4]):
        i = m.start()
        dest = a+i+5+struct.unpack_from('<i',text,i+1)[0]
        if dest not in expected:
            continue
        start,end = im.fde(a+i)
        data = text[start-a:end-a]
        ins = decode(data,start)
        k, = [j for j,x in enumerate(ins) if x.address==a+i]
        x = ins[k]
        if not (x.mnemonic=='call' and x.op_str==hex(dest)):
            raise AssertionError()
        if dest in CLASS:
            if not ([(y.mnemonic,y.op_str) for y in ins[k-3:k+2] if y!=x]==[
                ('mov','rdi, rax'),('mov','rsi, rbp'),('mov','rdx, r15'),('test','al, 1')]):
                raise AssertionError()
            if not (ins[k+4].op_str=='byte ptr [rdi + 8], dl'):
                raise AssertionError()
            if not (ins[k+5].op_str=='qword ptr [rdi], 3'):
                raise AssertionError()
        lo,hi = ins[max(k-6,0)].address,ins[k+5].address+ins[k+5].size
        rows.append(dict(caller=start,end=end,sha256=v.digest(data),site=a+i,target=dest,
                         sequence_start=lo,sequence=text[lo-a:hi-a].hex()))
    if not (Counter(r['target'] for r in rows)==expected):
        raise AssertionError()
    for group,roots in [(PAIR,[0x2bb7270,0x55defd0]),(SINGLE,[0x2c62820,0x55e16d0])]:
        for target,root in zip(group,roots):
            if not ({r['caller'] for r in rows if r['target']==target}=={root}):
                raise AssertionError()
    print('E8',len(rows),'parents',len({r['caller'] for r in rows}),'RELATIVE incoming 0')
    return rows


def family(im,rel):
    members = []
    for n,group in GROUPS:
        reference = None
        for j,a in enumerate(group):
            if not (im.exact_fde(a)==(a,a+n)):
                raise AssertionError()
            body = read(im,a,n)
            ins = decode(body,a)
            fields = {}
            local = bytearray(body)
            for x in ins:
                if x.mnemonic=='call' and x.op_str.startswith('0x'):
                    if not (x.imm_size==4):
                        raise AssertionError()
                    off,dest = x.address-a+x.imm_offset,x.operands[0].imm
                    if not (im.exact_fde(dest)[0]==dest):
                        raise AssertionError()
                elif 'rip' in x.op_str:
                    if not (x.disp_size==4):
                        raise AssertionError()
                    off,dest = x.address-a+x.disp_offset,x.address+x.size+x.disp
                else:
                    continue
                fields[off] = dest
                local[off:off+4] = bytes(4)
            if reference is None:
                reference,base,offsets = local,body,set(fields)
            if not (offsets==set(fields) and reference==local):
                raise AssertionError()
            diff = sum(x!=y for x,y in zip(body,base))
            row = dict(start=a,end=a+n,sha256=v.digest(body),fields=fields,
                       relative={x:rel[x] for x in fields.values() if x in rel},
                       family=next(iter(group)),different_bytes=diff)
            if a in SPOT:
                side = int(j>0)
                if not ((fields[512],fields[641])==(CLASS[side],AMOUNT[side])):
                    raise AssertionError()
                if not (im.location(fields[1195],rel)==('l1/src/spot_meta.rs',590,25)):
                    raise AssertionError()
                if not (rel[fields[493]]==0x369a210):
                    raise AssertionError()
            if a in AMOUNT:
                if not (fields[769]==fields[1864]==VALUE[j]):
                    raise AssertionError()
                tab = fields[917]
                if not (fields[1122]==tab):
                    raise AssertionError()
                offsets4 = [tab+d-a for d in struct.unpack('<4i',read(im,tab,16))]
                if not (offsets4==[0x46f,0xbdc,0x580,0x5c6]):
                    raise AssertionError()
                if not (all(a+d in {x.address for x in ins} for d in offsets4)):
                    raise AssertionError()
                row.update(table=tab,table_bytes=read(im,tab,16).hex(),targets=offsets4)
            if a in VALUE+PAIR+SINGLE:
                counts = Counter(fields.values())
                if not (counts[0x64e71b8]==counts[0x64e4ea8]==6):
                    raise AssertionError()
                if not (counts[0x35bf460]==counts[0x4556410]==1):
                    raise AssertionError()
                loc = (0x644d5f0,0x64aa2c0)[j]
                if not (counts[loc]==6 and im.location(loc,rel)==('l1/src/qtys/mod.rs',833,1)):
                    raise AssertionError()
                if not (counts[(0x2388380,0x513f0b0)[j]]==1):
                    raise AssertionError()
                if not (counts[(0x24cb0a0,0x57f3ba0)[j]]==(2 if a in PAIR else int(a in SINGLE))):
                    raise AssertionError()
            print('member',hex(a),n,len(fields),'diff vs first',diff)
            members.append(row)
    return members


def frame(im,objects,rows,a):
    matches = []
    for obj in objects:
        elf = ELFFile(io.BytesIO(obj))
        tab = elf.get_section_by_name('.symtab')
        for s in tab.iter_symbols():
            if '6health17h' in s.name and s['st_info']['type']=='STT_FUNC':
                matches.append((elf,tab,s))
    elf,tab,s = matches[0]
    if not (len(matches)==1 and s['st_size']==86 and s['st_value']==0):
        raise AssertionError()
    r, = [x for x in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
          if tab.get_symbol(x['r_info_sym'])['st_shndx']==s['st_shndx']]
    if not ((r['r_info_type'],r['r_addend'])==(2,0)):
        raise AssertionError()
    data = elf.get_section_by_name('.eh_frame').data()
    pos = r['r_offset']-8
    size,back,pc,length = struct.unpack_from('<4I',data,pos)
    if not ((size,pc,length)==(32,0,86)):
        raise AssertionError()
    cie = pos+4-back
    row, = [x for x in rows if x['start']==a]
    if not (row['lsda'] is None and data[cie:cie+24]==read(im,row['cie'],24)):
        raise AssertionError()
    f = row['fde']
    placed = bytearray(data[pos:pos+36])
    struct.pack_into('<Ii',placed,4,f+4-row['cie'],a-f-8)
    if not (placed==read(im,f,36)):
        raise AssertionError()
    print('unwind',hex(a),hex(row['cie']),hex(f),'24+36')
    return dict(row,cie_hex=data[cie:cie+24].hex(),source=data[pos:pos+36].hex(),placed=placed.hex())


def save(name,data):
    path = HERE/name
    if '--write' in sys.argv:
        path.write_bytes(data)
    if not (path.read_bytes()==data):
        raise AssertionError()
    print(name,v.digest(data))


def main(left,right):
    if not (left.resolve()!=right.resolve()):
        raise AssertionError()
    im = v.load_image(expected=v.TARGET)
    print(v.TARGET)
    rel = im.relative()
    if not (rel[0x64e71b8]==0x434f790 and rel[0x64e4ea8]==0x4524e40):
        raise AssertionError()
    members = family(im,rel)
    calls = incoming(im)
    frames = eh_frame_records(im.blob)[1]

    def objects(name):
        files = sorted(left.glob(name+'*.o'))
        if not (files):
            raise AssertionError()
        result = [p.read_bytes() for p in files]
        if not (result==[p.read_bytes() for p in sorted(right.glob(name+'*.o'))]):
            raise AssertionError()
        return result

    def compare(a,body,ops,fields):
        if not (im.exact_fde(a)==(a,a+len(body))):
            raise AssertionError()
        v.BODIES[a] = (a,a+len(body),'',fields)
        linked = read(im,a,len(body))
        bindings,masks,metrics = v.bind(a,body,ops,linked,im,rel)
        placed = bytearray(body)
        for i,(_,_,dest,_,_) in fields.items():
            if not (placed[i:i+4]==bytes(4)):
                raise AssertionError()
            struct.pack_into('<i',placed,i,dest-a-i-4)
        if not (placed==linked):
            raise AssertionError()
        print('compiled',hex(a),len(body),metrics['raw_equal_bytes'],metrics['equal_non_relocation_bytes'])
        return dict(start=a,end=a+len(body),body=body.hex(),source_body_sha256=v.digest(body),
                    target_body_sha256=v.digest(linked),placed=placed.hex(),relocations=masks,
                    comparison=metrics,bindings=bindings,symbols=[o[3] for o in ops])

    objs = objects('account')
    body,ops = v.function(objs,'6health17h')
    account,fields = v.function(objs,'7account17h')
    if not (len(body)==86 and len(account)==2440 and len(fields)==24):
        raise AssertionError()
    if not (ops[0][4]==account):
        raise AssertionError()
    records,windows = [],[]
    evidence = PACKET+'/windows.json'
    for i,(a,dest) in enumerate(zip(CLASS,VALUE)):
        rec = compare(a,body,ops,{20:(4,-4,dest,None,'7account17h')})
        rec['source_offset'] = 0
        rec['frame'] = frame(im,objs,frames,a)
        target = read(im,a,86)
        rec['controls'] = v.controls(a,body,ops,target,im,rel)
        for bad in [body[:-1],body+b'\0']:
            if not (v.rejected(a,bad,ops,target,im,rel)=='extent'):
                raise AssertionError()
        if not (v.rejected(a,body,ops,read(im,CLASS[1-i],86),im,rel)=='linked operand'):
            raise AssertionError()
        rec['edges'] = []
        for j in range(3):
            alt,other = v.function(objects('edge'+str(j)),'6health17h')
            if not (v.rejected(a,alt,other,target,im,rel)=='instruction mismatch'):
                raise AssertionError()
            diff = [k for k,(x,y) in enumerate(zip(body,alt,strict=True)) if x!=y]
            rec['edges'].append(dict(index=j,source=alt.hex(),different=diff))
        print('controls',rec['controls'],[r['different'] for r in rec['edges']])
        records.append(rec)
        windows.append(dict(id=PREFIX+f'{a:x}',component='exchange',target='node115',
            label=f'BOLE account class from three weighted collateral thresholds ({a:#x})',
            start=a,end=a+86,target_body_sha256=rec['target_body_sha256'],
            boundary_basis='Complete FDE and Rust STT_FUNC, direct spot caller, placed CIE/FDE',
            source_kind='Rust 1.95.0 layout probe with private valuation call, callee extent differs',
            source=dict(path=PACKET+'/bodies.bin',offset=0,length=86,encoding='binary',body_sha256=v.digest(body)),
            evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))

    # Check the actual account relocations against definitions in these same builds.
    native = objects('native')
    symbols = {s:b for o in objs+native for names,b,_ in v.object_functions(o) for s in names}
    helpers = []
    for a,role,n in [(0x35bf460,'search_tree',146),(0x4556410,'binary_search_by',308)]:
        sym, = [s for _,k,add,s,_ in fields if role in s and (k,add)==(4,-4)]
        if not (symbols[sym]==read(im,a,n) and im.exact_fde(a)==(a,a+n)):
            raise AssertionError()
        helpers.append(dict(start=a,end=a+n,symbol=sym,raw=v.digest(symbols[sym])))
        print('raw helper',hex(a),n)
    panic = (9,-4,0x64df830,0x1680c10,'unwrap_failed')
    for a,l1,l2 in [(0x2388380,0x642fbc0,0x642e318),(0x513f0b0,0x64a3718,0x64a2068),
                    (0x434f790,0x6476a48,0x64768d8)]:
        it = a!=0x434f790
        key = '4next17h' if it else '5value17h'
        raw,operands = v.function(objs if it else native,key)
        refs = [s for _,k,add,s,_ in fields if key in s and (k,add)==(4 if it else 9,-4)]
        if not (len(refs)==(1 if it else 5) and all(symbols[s]==raw for s in refs)):
            raise AssertionError()
        path = 'library/alloc/src/collections/btree/navigate.rs' if it else 'l1/src/spot_meta.rs'
        coords = [(534,47),(161,36)] if it else [(1206,57),(119,33)]
        roles = {} if it else {101:(9,-4,0x64dfaf8,0x63efec0,'__udivti3')}
        locations = []
        for (line,col),slot,off in zip(coords,[l1,l2],[521,536] if it else [346,359]):
            if not (im.location(slot,rel)==(path,line,col)):
                raise AssertionError()
            data, = [z for i,_,_,s,z in operands if i==off and '.data.rel.ro' in s]
            if not (len(data)==24):
                raise AssertionError()
            if it:
                if not (struct.unpack_from('<II',data,16)==(line,col)):
                    raise AssertionError()
            locations.append(dict(address=slot,path=path,line=line,column=col,source=data.hex()))
            roles[off] = (2,-4,slot,None,path)
        for off in ([527,542] if it else [352,365]):
            roles[off] = panic
        helpers.append(dict(compare(a,raw,operands,roles),locations=locations))

    for a in VALUE:
        if not (im.exact_fde(a)[1]-a!=len(account)):
            raise AssertionError()
        print('extent mismatch',hex(a),2387,len(account))
    miss = dict(starts=VALUE,source=account.hex(),fields=[r[:4] for r in fields],
                targets=[read(im,a,2387).hex() for a in VALUE])
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET),
               windows=windows,records=records,valuation=miss,helpers=helpers,members=members,callers=calls)
    save('bodies.bin',body)
    save('windows.json',(json.dumps(doc,indent=1)+'\n').encode())


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        if not (HERE==Path(PACKET).resolve()):
            raise AssertionError()
        sys.path.insert(0,str(BASE/'RE-006-node115-orderbook-fde-rebuild'))
        import register as reg
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/fp-exchange.json'
        reg.PINNED = ('README.md','check.py','account.rs','build.sh','windows.json','bodies.bin')
        reg.main()

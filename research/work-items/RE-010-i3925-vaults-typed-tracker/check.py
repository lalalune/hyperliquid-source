"""RE-010 #3925. Typed SubAccountTracker JSON writer and its two collect_seq calls."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/'+HERE.name
lib = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-sub-pretty/check.py'))
v, reg, extents, frame = (lib[k] for k in ('v','reg','extents','frame'))
PAIRS = {748:(0x274c490,0x4d6e850), 2461:(0x2573ae0,0x504f720), 1685:(0x2522930,0x5010cf0)}
REGIONS = [(0x2ce5d40,0x274bc70,0x2897360),(0x56706c0,0x4d6e0f0,0x4d6f9c0)]
KEYS = (b'user_to_sub_accounts',b'sub_account_to_master')
TRACKER = 'SubAccountTracker$GT$9serialize'


def objects(directory):
    functions = {}
    for path in sorted((directory/'deps').glob('*.trading_state_encoders-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:
                continue
            if TRACKER not in sym.name and sym['st_size'] not in (520,1685,2461,142,260,836):
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value']==0 and sym['st_size']==sec['sh_size']
            rela = obj.get_section_by_name('.rela'+sec.name)
            assert rela['sh_info']==sym['st_shndx']
            slots = []
            for r in rela.iter_relocations():
                y = tab.get_symbol(r['r_info_sym'])
                name = y.name or obj.get_section(y['st_shndx']).name
                slots.append(dict(offset=r['r_offset'],kind=r['r_info_type'],width=4,
                                  addend=r['r_addend'],symbol=name,rodata_bytes=None))
            functions[sym.name] = sec.data(),slots
    return functions


def relatives(elf):
    return {p:d for p,k,d in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()) if k==8}


def location(blob,rel,p):
    n,line,col = struct.unpack('<QII',v.va_bytes(blob,p+8,16))
    assert v.va_bytes(blob,rel[p],n).endswith((b'/serde_json/src/ser.rs',b'/serde_json-1.0.154/src/ser.rs'))
    return line,col


def extract(directory):
    funcs = objects(directory)
    writer, = [s for s,(b,_) in funcs.items() if TRACKER in s and len(b)==748]
    names = {748:writer}
    for r in funcs[writer][1]:
        if r['offset'] in (171,279):
            s = r['symbol']
            assert '11collect_seq' in s
            names[len(funcs[s][0])] = s
    assert names.keys()==PAIRS.keys()
    exe = (directory/'trading_state_encoders_bin').read_bytes()
    elf = ELFFile(io.BytesIO(exe))
    fs = extents(exe)
    table = elf.get_section_by_name('.symtab')
    rel = relatives(elf)
    result,helpers = {},{}
    for n,name in names.items():
        b,rs = funcs[name]
        sym, = table.get_symbol_by_name(name)
        start = sym['st_value']
        f = fs[start]
        assert sym['st_size']==n==f['end']-start and f['lsda'] is None
        assert v.bp.compare(b,v.va_bytes(exe,start,n),rs)['relocation_qualified']
        for r in rs:
            s = r['symbol']
            i = r['offset']
            assert r['kind'] in (2,4,9) and r['addend']==-4 and b[i:i+4]==bytes(4)
            if r['kind']==2:
                y, = table.get_symbol_by_name(s)
                a,k = y['st_value'],y['st_size']
                if k==24:
                    r['location'] = location(exe,rel,a)
                else:
                    r['rodata_bytes'] = v.va_bytes(exe,a,k).hex()
            if r['kind']==4:
                assert b[i-1]==0xe8
                if s not in names.values():
                    helpers[s] = funcs[s]
        result[n] = (b,rs,f,frame(exe,f,'cie'),frame(exe,f,'fde'))
    return v.sha(exe),result,helpers


def predict(blob,fs,index):
    caller,row,agent = REGIONS[index]
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for n,starts in PAIRS.items():
        for a in starts:
            assert v.va_bytes(blob,a,n)==bytes(n)

    def length(a):
        return fs[a]['end']-a if a in fs else 0

    witnesses = {}
    def edges(a):
        refs = []
        for i in md.disasm(v.va_bytes(blob,a,length(a)),a):
            if 'rip' in i.op_str:
                refs.append((i.address,i.address+i.size+i.disp))
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                refs.append((i.address,i.operands[0].imm))
        assert i.address+i.size==fs[a]['end']
        witnesses[a] = refs
        return [x for _,x in refs]

    outer = edges(caller)
    assert length(caller)==201 and length(row)==836
    key,key_fn,parent,_,panic,panic_loc,panic_slot,reserve = outer
    assert v.va_bytes(blob,key,19)==b'sub_account_tracker'
    assert witnesses[caller][2][0]==caller+90 and parent==PAIRS[748][index]
    assert length(key_fn)==520 and length(reserve)==142
    sub = edges(row)
    assert sub[3]==key_fn and sub[6]==key_fn and sub[4]==sub[7] and length(sub[4])==260
    assert sub[-10:-7]==[panic,panic_loc,panic_slot]
    addloc,add,subloc,subslot = sub[-4:]
    peer = edges(agent)
    second, = [x for x in peer if length(x)==1685]
    assert second==PAIRS[1685][index]
    alt, = [x for x in peer if length(x)==2461]
    sibling = edges(alt)
    assert sibling[4]==sub[4] and sibling[9]!=row and sibling[0]==reserve
    assert sibling[-3::2]==[add,subslot]
    first = min(PAIRS[2461],key=lambda a:abs(a-alt))
    assert first==PAIRS[2461][index] and first!=alt
    ro = ELFFile(io.BytesIO(blob)).get_section_by_name('.rodata')
    raw = ro.data()
    hits = []
    pos = 0
    while (pos:=raw.find(b''.join(KEYS),pos))>=0:
        hits.append(ro['sh_addr']+pos)
        pos += 1
    assert len(hits)==8
    pool = min(hits,key=lambda x:abs(x-sub[0]))
    locs = {(664,42):panic_loc,(2022,9):addloc,(2032,9):subloc,
            (1979,9):sibling[-4],(1989,9):sibling[-2]}
    elf = ELFFile(io.BytesIO(blob))
    rel = relatives(elf)
    for site,p in locs.items():
        assert location(blob,rel,p)==site
    dyn = elf.get_section_by_name('.rela.dyn')
    memcpy = sibling[1]
    info, = [k for p,k,d in struct.iter_unpack('<QQq',dyn.data()) if p==memcpy and d==0]
    assert info&0xffffffff==6 and elf.get_section(dyn['sh_link']).get_symbol(info>>32).name=='memcpy'
    assert [length(rel[x]) for x in (panic_slot,add,subslot)]==[18,25,25]
    return dict(edges=witnesses,pools=hits,pool=pool,locations={str(k):x for k,x in locs.items()},
                sizes={520:key_fn,142:reserve,836:row,260:sub[4],2461:first,1685:second},
                panic=panic,slots={'memcpy':memcpy,'5panic':panic_slot,
                                   'add_overflow':add,'sub_overflow':subslot})


def bind(proof,result,helpers):
    lengths = {s:len(b) for s,(b,rs) in helpers.items()}
    for n,(b,rs,*_) in result.items():
        for r in rs:
            if '11collect_seq' in r['symbol']:
                assert n==748
                lengths[r['symbol']] = {171:2461,279:1685}[r['offset']]
    bindings = {}
    for n,(b,rs,*_) in result.items():
        for r in rs:
            s = r['symbol']
            if r['kind']==4:
                dst = proof['sizes'][lengths[s]]
            elif r['kind']==9:
                dst, = [d for k,d in proof['slots'].items() if k in s]
            elif 'location' in r:
                dst = proof['locations'][str(r['location'])]
            else:
                literal = bytes.fromhex(r['rodata_bytes'])
                if literal.startswith(b'internal error:'):
                    dst = proof['panic']
                else:
                    dst = proof['pool']+len(KEYS[0])*KEYS.index(literal)
            assert bindings.setdefault(s,dst)==dst
    return bindings


def link(a,b,rs,bindings):
    code = bytearray(b)
    for r in rs:
        i = r['offset']
        struct.pack_into('<i',code,i,bindings[r['symbol']]-a-i-4)
    return bytes(code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    dirs = [Path(f'work/v26/e{i}/x86_64-unknown-linux-gnu/release') for i in (1,2,3)]
    assert len({d.resolve() for d in dirs})==3
    data = v.load_target()
    fs = extents(data)
    print(v.TARGET_SHA256)
    checksum,result,helpers = extract(dirs[0])
    assert (checksum,result,helpers)==extract(dirs[1])
    print('two builds agree')
    control = objects(dirs[2])
    sizes = sorted(len(b) for k,(b,_) in control.items() if TRACKER in k)
    assert sizes==[318,318,764]
    negatives = [(b,rs) for k,(b,rs) in control.items() if '11collect_seq' in k and len(b) in (1685,2461)]
    assert len(negatives)==8 and all(not v.masked_hits(data,b,rs) for b,rs in negatives)
    print('iterator writer sizes',sizes,'and',len(negatives),'equal-size collectors without masked hit')
    view = v.TextView(data)
    base = data.index(view.blob)-view.va
    blank = bytearray(data)
    for n,pair in PAIRS.items():
        for a in pair:
            blank[base+a:base+a+n] = bytes(n)
    predictions = [predict(bytes(blank),fs,i) for i in range(2)]
    assignments = [bind(q,result,helpers) for q in predictions]
    for i,proof in enumerate(predictions):
        for name,(b,rs) in sorted(helpers.items(),key=lambda h:len(h[1][0])):
            a = proof['sizes'][len(b)]
            assert len(b)==fs[a]['end']-a
            t = v.va_bytes(data,a,len(b))
            assert v.bp.compare(b,t,rs)['relocation_qualified']
            print('helper',hex(a),len(b),len(rs),v.sha(b))
    existing = reg.load()['windows']
    records,windows,placed,unlinked = [],[],b'',b''
    for n,(b,rs,src,cie,fde) in result.items():
        assert v.masked_hits(data,b,rs)==list(PAIRS[n])
        assert len(rs)=={748:20,2461:36,1685:23}[n]
        unlinked += b
        for i,a in enumerate(PAIRS[n]):
            row = fs[a]
            assert row['section']=='.text' and row['end']==a+n and row['lsda'] is None
            code = link(a,b,rs,assignments[i])
            t = v.va_bytes(data,a,n)
            assert code==t and v.masked_hits(data,code,[])==[a]
            crossed = link(a,b,rs,assignments[1-i])
            assert crossed!=t and not v.masked_hits(data,crossed,[])
            assert v.bp.compare(b,crossed,rs)['relocation_qualified']
            assert not v.bp.compare(b,v.va_bytes(data,a+1,n),rs)['relocation_qualified']
            before,dsts,lits,neg = v.check(data,a,b,rs)
            assert dsts==[assignments[i][r['symbol']] for r in rs] and lits==(3 if n==748 else 0)
            count = n-len(rs)*4
            assert neg==dict(bit_flip_sites=count,bit_flips_rejected=count,
                             reloc_shifts_rejected=len(rs),truncation_rejected=1)
            for r in rs:
                bad = bytearray(code)
                bad[r['offset']] ^= 1
                assert bad!=t
            assert frame(data,row,'cie')==cie
            moved = bytearray(fde)
            struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],a-row['fde']-8)
            assert frame(data,row,'fde')==moved
            print(hex(a),before['raw_equal_bytes'],count,len(rs),n,len(cie),len(moved),v.sha(code))
            records.append(dict(start=a,end=a+n,object_offset=len(unlinked)-n,placed_offset=len(placed),
                                object_sha256=v.sha(b),placed_sha256=v.sha(code),slots=rs,destinations=dsts,
                                target_frame=row,placed_fde=moved.hex(),cie=cie.hex(),before=before,controls=neg))
            if n==748:
                old, = [w for w in existing if w['target']=='node115' and w['start']<a+n and w['end']>a]
                if old.get('placement_evidence')==PACKET+'/records.json':
                    old = old['prior_candidate']
                assert old['id']==f'node115-fp-ser3-vaults-{a:x}' and old['component']=='vaults'
                assert old['start']==a and old['end']==a+n and old['target_body_sha256']==v.sha(code)
                original = old['prior_candidate']['source']
                assert original['body_sha256']==v.sha(b)
                source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=n,body_sha256=v.sha(code))
                w = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                         boundary_basis='Complete .text FDE, two typed Rust builds, six erased bodies and CIE/FDE replay')
                del w['relocations']
                windows.append(w)
            placed += code
    print('all crossed assignments, low-bit flips, shifted starts, masks and truncations rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,regions=predictions,records=records)
    files = {'placed.bin':placed,'object.bin':unlinked,'records.json':(json.dumps(doc,indent=1)+'\n').encode()}
    for key,b in files.items():
        if args.write:
            (HERE/key).write_bytes(b)
        saved = (HERE/key).read_bytes()
        if key=='records.json':
            assert stable(saved)==stable(b)
        else:
            assert saved==b
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


def stable(doc):
    # Compare symbol equality relationships without depending on build directory hashes.
    doc = json.loads(doc)
    ids = {}
    for row in doc['records']:
        for field in row['slots']:
            s = field['symbol']
            field['symbol'] = ids.setdefault(s,len(ids))
    return doc


if __name__=='__main__':
    main()

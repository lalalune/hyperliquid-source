"""RE-010 #3925. Typed SubAccountTracker JSON writer and two map entry calls."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-tracker-entry'
lib = runpy.run_path('research/work-items/RE-010-i3925-vaults-sub-pretty/check.py')
v, reg, extents, frame = (lib[k] for k in ('v','reg','extents','frame'))

PARENT, FIRST, SECOND = 0x366bd60, 0x4650f90, 0x4643690
TARGETS = {573:PARENT,2532:FIRST,1751:SECOND}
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
            if TRACKER not in sym.name and sym['st_size'] not in (142,2635,1900):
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
    writer, = [s for s,(b,_) in funcs.items() if TRACKER in s and len(b)==573]
    names = {573:writer}
    for r in funcs[writer][1]:
        if r['offset'] in (103,149):
            s = r['symbol']
            assert '15serialize_entry' in s
            assert len(funcs[s][0])=={103:2635,149:1900}[r["offset"]]
    assert set(names)=={573}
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


def predict(blob,fs):
    caller,row,agent = 0x3d2b4f0,0x366b500,0x3be9d50
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for n,a in TARGETS.items():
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
    assert witnesses[caller][2][0]==caller+90 and parent==PARENT
    assert length(key_fn)==520 and length(reserve)==142
    sub = edges(row)
    assert sub[3]==key_fn and sub[6]==key_fn and sub[4]==sub[7] and length(sub[4])==260
    assert sub[-10:-7]==[panic,panic_loc,panic_slot]
    addloc,add,subloc,subslot = sub[-4:]
    peer = edges(agent)
    second, = [x for x in peer if length(x)==1751]
    assert second==SECOND
    alt, = [x for x in peer if length(x)==2532]
    sibling = edges(alt)
    assert sibling[5]==sub[4] and sibling[10]!=row and sibling[1]==reserve and sibling[0]==key_fn
    assert sibling[-3::2]==[add,subslot]
    first, = [a for a in fs if a!=alt and length(a)==2532 and abs(a-alt)<0x400000]
    assert first==FIRST and first!=alt and length(agent)==365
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
    memcpy = sibling[2]
    info, = [k for p,k,d in struct.iter_unpack('<QQq',dyn.data()) if p==memcpy and d==0]
    assert info&0xffffffff==6 and elf.get_section(dyn['sh_link']).get_symbol(info>>32).name=='memcpy'
    assert [length(rel[x]) for x in (panic_slot,add,subslot)]==[18,25,25]
    assert length(rel[outer[3]])==121 and outer[3]==sub[12]
    return dict(edges=witnesses,pools=hits,pool=pool,locations={str(k):x for k,x in locs.items()},
                sizes={520:key_fn,142:reserve,836:row,260:sub[4],2532:first,1751:second},
                panic=panic,slots={'6syntax':outer[3],'memcpy':memcpy,'5panic':panic_slot,
                                   'add_overflow':add,'sub_overflow':subslot})


def bind(proof,result,helpers):
    lengths = {s:len(b) for s,(b,rs) in helpers.items()}
    for n,(b,rs,*_) in result.items():
        for r in rs:
            if '15serialize_entry' in r['symbol']:
                assert n==573
                lengths[r['symbol']] = {103:2532,149:1751}[r['offset']]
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

    data = v.load_target()
    fs = extents(data)
    print(v.TARGET_SHA256)
    dirs = [Path(f'work/v28/{d}/x86_64-unknown-linux-gnu/release') for d in ('c32','repeat')]
    assert dirs[0].resolve()!=dirs[1].resolve()
    checksum,result,helpers = extract(dirs[0])
    assert (checksum,result,helpers)==extract(dirs[1])
    print('two builds agree')
    view = v.TextView(data)
    base = data.index(view.blob)-view.va
    blank = bytearray(data)
    for n,a in TARGETS.items():
        blank[base+a:base+a+n] = bytes(n)
    proof = predict(bytes(blank),fs)
    bindings = bind(proof,result,helpers)
    print('key pair',hex(proof['pool']))
    for name,(b,rs) in sorted(helpers.items(),key=lambda h:len(h[1][0])):
        if '15serialize_entry' in name:
            a = bindings[name]
            n = fs[a]['end']-a
            assert (len(b),n) in ((2635,2532),(1900,1751))
            print('different extent',hex(a),len(b),n,v.sha(b))
            continue
        a = proof['sizes'][len(b)]
        assert len(b)==fs[a]['end']-a
        t = v.va_bytes(data,a,len(b))
        assert v.bp.compare(b,t,rs)['relocation_qualified']
        print('helper',hex(a),len(b),len(rs),v.sha(b))
    existing = reg.load()['windows']
    records,windows,placed,unlinked = [],[],b'',b''
    for n,(b,rs,src,cie,fde) in result.items():
        a = TARGETS[n]
        hits = v.masked_hits(data,b,rs)
        assert hits==[a]
        print('masked',hex(a),[hex(x) for x in hits])
        assert len(rs)==14
        unlinked += b
        row = fs[a]
        assert row['section']=='.text' and row['end']==a+n and row['lsda'] is None
        code = link(a,b,rs,bindings)
        t = v.va_bytes(data,a,n)
        assert code==t and v.masked_hits(data,code,[])==[a]
        assert n==573
        for pool in proof['pools']:
            if pool==proof['pool']:
                continue
            wrong = bind(dict(proof,pool=pool),result,helpers)
            crossed = link(a,b,rs,wrong)
            assert crossed!=t and not v.masked_hits(data,crossed,[])
            assert v.bp.compare(b,crossed,rs)['relocation_qualified']
        assert not v.bp.compare(b,v.va_bytes(data,a+1,n),rs)['relocation_qualified']
        before,dsts,lits,neg = v.check(data,a,b,rs)
        assert dsts==[bindings[r['symbol']] for r in rs] and lits==2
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
                            object_sha256=v.sha(b),placed_sha256=v.sha(code),slots=rs,destinations=dsts,masked_hits=hits,
                            target_frame=row,placed_fde=moved.hex(),cie=cie.hex(),before=before,controls=neg))
        if n==573:
            old, = [w for w in existing if w['target']=='node115' and w['start']<a+n and w['end']>a]
            if old.get('placement_evidence')==PACKET+'/records.json':
                old = old['prior_candidate']
            assert old['id']==f'node115-fp-ser2-vaults-{a:x}' and old['component']=='vaults'
            assert old['start']==a and old['end']==a+n and old['target_body_sha256']==v.sha(code)
            original = old['prior_candidate']['source']
            assert original['body_sha256']==v.sha(b)
            source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=n,body_sha256=v.sha(code))
            w = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                     boundary_basis='Complete .text FDE, two typed Rust builds, three erased bodies and CIE/FDE replay')
            del w['relocations']
            windows.append(w)
        placed += code
    assert (0x465143f,0x366b500) in [(i.address,i.address+5+struct.unpack('<i',i.bytes[1:])[0])
        for i in capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(
            v.va_bytes(data,FIRST,2532),FIRST) if i.bytes[0]==0xe8]
    entries = []
    for dst,k in ((FIRST,103),(SECOND,149)):
        s, = [x['symbol'] for x in result[573][1] if x['offset']==k]
        b,rs = helpers[s]
        target = v.va_bytes(data,dst,fs[dst]['end']-dst)
        assert len(b)!=len(target)
        entries.append(dict(start=dst,end=fs[dst]['end'],target_sha256=v.sha(target),
                            length=len(b),object_sha256=v.sha(b),fields=[r['offset'] for r in rs]))
    print('seven alternate key assignments, low-bit flips, shifted starts, masks and truncations rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,region=proof,records=records,unmatched_calls=entries)
    files = {'placed.bin':placed,'object.bin':unlinked,'records.json':(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode()}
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

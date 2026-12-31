"""RE-010 #3925. Place the pretty JSON writer from independent #115 references."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
parent = runpy.run_path('research/work-items/RE-010-i3925-vaults-borrowed-parents/check.py')
v, reg = parent['v'], parent['reg']
extents, frame = parent['extents'], parent['frame']
PACKET = 'research/work-items/RE-010-i3925-vaults-vault-pretty'
BIN = 'hl_i3925_b8_json_pretty'
def build(out,n):
    release = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in (release/'deps').glob(BIN+'-*.rcgu.o'):
        obj = p.read_bytes()
        if obj.startswith(b'\x7fELF') and not p.name.endswith('.rcgu.o.rcgu.o'):
            for name,b,rs in v.object_relocated_functions(obj):
                funcs[name] = b,rs
    part = 'Vault'
    name, = [s for s in funcs if f'sub..{part}$GT$9serialize' in s]
    body,slots = funcs[name]
    helpers = {r['symbol']:funcs[r['symbol'].removeprefix('.text.')] for r in slots if r['kind']==4}
    exe = release/BIN
    linked = exe.read_bytes()
    with exe.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        row = extents(linked)[a]
        assert sym['st_size']==len(body)==row['end']-a==n and row['lsda'] is None
        assert v.bp.compare(body,v.va_bytes(linked,a,n),slots)['relocation_qualified']
    return name,body,slots,helpers,row,frame(linked,row,'cie'),frame(linked,row,'fde')


# External collector, call site, MessagePack Vault, JSON SubAccount, JSON VaultUserState.
CASES = {
    0x28ba160:(0x2538480,0x253886d,0x28b9e30,0x274bc70,0x28ba7f0),
    0x44a6320:(0x4633d10,0x46340fd,0x44a66f0,0x366b500,0x44a7170),
    0x4d7ea60:(0x5022700,0x5022aed,0x4d7ee30,0x4d6e0f0,0x4d7f660),
}
N = 976


def predict(data,fdes,a):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    for x in CASES:
        assert v.va_bytes(data,x,N)==bytes(N)

    def size(x):
        return fdes[x]['end']-x if x in fdes else 0

    def instructions(x):
        assert x not in CASES
        return cs.disasm(v.va_bytes(data,x,size(x)),x)

    def edges(x):
        refs = {}
        for i in instructions(x):
            if 'rip' in i.op_str:
                refs.setdefault(i.address+i.size+i.disp,i.address)
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                refs.setdefault(i.operands[0].imm,i.address)
        return list(refs)

    collector,site,rmp,sub,state = CASES[a]
    assert any(i.address==site and i.mnemonic=='call' and i.size==5 and
               i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==a
               for i in instructions(collector))
    m,s,u = edges(rmp),edges(sub),edges(state)
    keys = [m[2],m[4]]
    cursor = m[5]
    for index,key in enumerate((b'name',b'description',b'create_time',b'vault_user',b'leader',
                b'user_states',b'leader_commission',b'is_closed',b'lockup_duration',
                b'allow_deposits',b'relationship',b'always_close_on_withdraw',b's')):
        if index >= 2:
            keys.append(cursor)
            cursor += len(key)
        assert v.va_bytes(data,keys[index],len(key))==key
    assert all(keys[j] in m for j in (3,4,7,9,11))
    assert u[1]==s[3] and u[-1]==s[15] and u[-3]==s[9]
    keyfn,reserve,syntax = s[3],s[9],s[10]
    assert [size(x) for x in (s[1],keyfn,s[4],reserve,u[8])]==[322,520,260,142,330]
    groups = {}
    for x,f in fdes.items():
        n = f['end']-x
        if f['section']=='.text' and n in (55,151,186,201,291,390):
            refs = edges(x)
            if refs and refs[0] in (keyfn,keys[5],keys[10],keys[12]):
                groups.setdefault(n,{})[x] = refs

    def pick(n,pred):
        result, = [x for x,refs in groups[n].items() if pred(refs)]
        return result

    leader = pick(186,lambda r:r[:2]==[keyfn,s[4]])
    users = pick(55,lambda r:r==[keys[5],syntax])
    commission = pick(390,lambda r:r[0]==keyfn and r[2:]==[s[8],*s[11:14],reserve])
    boolean = pick(291,lambda r:r==[keyfn,*s[11:14],reserve])
    relationship = pick(201,lambda r:r[:2]==[keys[10],keyfn])
    status = pick(201,lambda r:r[:2]==[keys[12],keyfn])
    # Where there is no 230-byte out-of-line conversion, test aliasing
    # lockup to the inline floating point entry instead.
    out = [x for x,r in groups[151].items() if r[0]==keyfn and size(r[1])==230 and
           edges(r[1])==[groups[390][commission][1],s[8],reserve]]
    if out:
        lockup, = out
    else:
        lockup = commission
    print(hex(site),'->',hex(a),'lockup',hex(lockup),'commission',hex(commission),
          'keyed helpers',*[hex(x) for x in (users,relationship,status)])
    targets = [keys[0],s[1],keys[1],s[1],keys[2],keyfn,u[6],keys[3],keyfn,s[4],
               keys[4],leader,users,keys[6],commission,keys[7],boolean,keys[8],lockup,
               keys[9],boolean,relationship,keys[11],boolean,status,u[8],syntax,
               reserve,*s[11:14],reserve,reserve,*u[-2:]]
    assert len(targets)==35
    return dict(collector=collector,site=site,targets=targets,keys=keys,
                edges={rmp:m,sub:s,state:u},candidates=groups,conversion=out)


def evaluate(data,fdes,a,result,proof):
    name,body,slots,helpers,src,cie,fde = result
    size = len(body)
    row = fdes[a]
    assert row['end']==a+size and row['section']=='.text' and row['lsda'] is None
    hits = v.masked_hits(data,body,slots)
    assert hits==list(CASES)
    target = v.va_bytes(data,a,size)
    code = bytearray(body)
    callees = {}
    bindings = {}
    for r,d in zip(slots,proof['targets'],strict=True):
        pos = r['offset']
        assert r['addend']==-4 and code[pos:pos+4]==bytes(4)
        assert r['kind']==2 or (r['kind']==4 and code[pos-1]==0xe8) or (r['kind']==9 and (code[pos-2:pos]==b'\xff\x15' or r['symbol']=='memcpy'))
        struct.pack_into('<i',code,pos,d-a-pos-4)
        assert bindings.setdefault(r['symbol'],d)==d
        if r['kind']==4 and pos == next(slot['offset'] for slot in slots if slot['symbol']==r['symbol']):
            b,rs = helpers[r['symbol']]
            t = v.va_bytes(data,d,fdes[d]['end']-d)
            diff = None if len(b)!=len(t) else [i for i in range(len(b)) if b[i]!=t[i] and i not in v.mask_of(rs)]
            callees[pos] = dict(dest=d,size=len(b),target_size=len(t),object_sha256=v.sha(b),
                target_sha256=v.sha(t),slots=[s['offset'] for s in rs],unmasked_diffs=diff)
            print('helper',hex(d),len(b),len(t),diff)
    assert len(callees)==13
    assert sum(h['unmasked_diffs']==[] for h in callees.values()) == (8 if a==0x44a6320 else 9)
    code = bytes(code)
    assert code==target and v.masked_hits(data,code,[])==[a]
    before,actual,_,neg = v.check(data,a,body,slots)
    assert actual==proof['targets']
    outside = size-4*len(slots)
    assert neg==dict(bit_flip_sites=outside,bit_flips_rejected=outside,reloc_shifts_rejected=len(slots),truncation_rejected=1)
    for r in slots:
        bad = bytearray(code)
        bad[r['offset']] ^= 1
        assert bad!=target
    assert cie==frame(data,row,'cie')
    moved = bytearray(fde)
    struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],a-row['fde']-8)
    assert moved==frame(data,row,'fde')
    print(hex(a),v.sha(body),before['raw_equal_bytes'],outside,len(slots),v.sha(code),size,len(cie),len(fde))
    print('three erased functions, two builds, all wrong destinations rejected',neg)
    item = dict(target_sha256=v.TARGET_SHA256,start=a,end=a+size,source_frame=src,target_frame=row,
                cie=cie.hex(),source_fde=fde.hex(),placed_fde=moved.hex(),symbol=name,slots=slots,masked_hits=hits,
                object_sha256=v.sha(body),target_body_sha256=v.sha(code),before=before,
                after=v.bp.compare(code,target,[]),witnesses=proof,helpers=callees,controls=neg)
    return item,code


def stable(doc):
    # Ignore only local symbol hashes and pre-placement frame coordinates across paths.
    for row in doc['records']:
        for obj in [row,*row['slots']]:
            obj['symbol'] = re.sub(r'[a-f0-9]{16,32}|(?<=\.llvm\.)\d+', '<hash>', obj['symbol'])
        del row['source_frame'],row['source_fde']
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',nargs=2,type=Path)
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    assert args.dirs[0].resolve()!=args.dirs[1].resolve()
    result = build(args.dirs[0],N)
    assert result==build(args.dirs[1],N)
    body,slots = result[1:3]
    assert len(slots)==35
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    blind = bytearray(data)
    for a in CASES:
        blind[base+a:base+a+N]=bytes(N)
    predictions = {a:predict(bytes(blind),fdes,a) for a in CASES}
    existing = reg.load()['windows']
    records,windows,placed = [],[],b''
    for a,proof in predictions.items():
        item,code = evaluate(data,fdes,a,result,proof)
        wrong = bytearray(code)
        for i,j in ((2,4),(4,2)):
            pos = slots[i]['offset']
            struct.pack_into('<i',wrong,pos,proof['targets'][j]-a-pos-4)
        assert wrong!=code and not v.masked_hits(data,wrong,[])
        assert not v.bp.compare(body,v.va_bytes(data,a+1,N),slots)['relocation_qualified']
        item['swapped_key_diff'] = [i for i in range(N) if wrong[i]!=code[i]]
        print('description/create_time swap rejected',item['swapped_key_diff'],'shift rejected')
        # Cross-check the lockup decision against every regional wrapper
        # and the inline alternative, including the aliased middle copy.
        proof_keys = proof['candidates'][151]
        options = set(proof_keys) | {proof['targets'][14]}
        pos = slots[18]['offset']
        for candidate in options:
            alt = bytearray(code)
            struct.pack_into('<i',alt,pos,candidate-a-pos-4)
            assert (alt==code) == (candidate==proof['targets'][18])
        print(len(options),'lockup alternatives including one exact match')
        records.append(item)
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+N and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-i3925-b8-vaults-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['target_body_sha256']==v.sha(code)
        src = old['source']
        assert src['body_sha256']==v.sha(body)
        assert Path(src['path']).read_bytes()[src['offset']:src['offset']+N]==body
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(placed),length=N,body_sha256=v.sha(code))
        w = dict(old,prior_candidate=old,placement_evidence=PACKET+'/records.json',source=source,
                 boundary_basis='Complete #115 .text FDE, rebuilt STT_FUNC, held-out placement and CIE/FDE replay in RE-010-i3925-vaults-vault-pretty')
        del w['relocations']
        windows.append(w)
        placed += code
    files = {'records.json':(json.dumps(dict(target_sha256=v.TARGET_SHA256,records=records),indent=1, sort_keys=True)+'\n').encode(),
             'placed.bin':placed,'object.bin':body}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            assert stable(json.loads(saved))==stable(json.loads(b))
        else:
            assert saved==b
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


if __name__=='__main__':
    main()

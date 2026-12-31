"""RE-010 #3925. Place LiquidatorMode and backstop and vault API writers from external witnesses."""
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
PACKET = 'research/work-items/RE-010-i3925-vaults-liquidator'
lib = runpy.run_path('research/work-items/RE-010-i3925-vaults-sub-pretty/check.py')
v, reg, extents, frame = (lib[k] for k in ('v', 'reg', 'extents', 'frame'))
BIN = 'dex_codec115'
RMP = 0x44a38a0
# Mode writer -> JSON parent, direct action field, two-variant JSON writer
MODES = {0x2bc5ac0:(0x2bc6fd0,0x21f63f0,0x28bb280),
         0x44a2430:(0x44a3bd0,0x4128260,0x44a7d60),
         0x54a0510:(0x54a1170,0x5270d40,0x4d7ff00)}
SIZES = {a:301 for a in MODES} | {RMP:804}


PARENTS = [x[0] for x in MODES.values()]
SIZES.update({x:451 for x in PARENTS})
# hil caller, other mode caller, optional number, price pair, end, key witness.
CONTEXT = [(0x2ce4550,0x25b5f70,0x2c68690,0x2755010,0x2bb0ed0,0x2ce7240),
           (0x3d2c870,0x47323c0,0x3c2df50,0x3bee490,0x44942a0,0x44a0ca0),
           (0x5672250,0x507c450,0x55e88c0,0x4d753b0,0x549c1a0,0x5677610)]


API = {0x2ed7b10:454,0x2ed8510:326,0x2f13010:357,0x2f135d0:371}
SIZES.update(API)


def build(out,api=False):
    release = out/'release'
    funcs = {}
    for p in sorted((release/'deps').glob(BIN+'-*.rcgu.o')):
        if p.name.endswith('.rcgu.o.rcgu.o'):
            continue
        obj = p.read_bytes()
        if obj.startswith(b'\x7fELF'):
            for name,b,rs in v.object_relocated_functions(obj):
                funcs[name] = b,rs
    exe = (release/BIN).read_bytes()
    tab = ELFFile(io.BytesIO(exe)).get_section_by_name('.symtab')
    frames = extents(exe)
    results = {}

    def params(n):
        s, = [k for k,(b,_) in funcs.items() if '..Hip3BackstopLiquidatorParams$GT$9serialize' in k and len(b)==n]
        return s

    # Follow the 451-byte JSON parent's mode call to distinguish the two 301-byte variants.
    names = {301:funcs[params(451)][1][2]['symbol'],804:params(804),451:params(451)}
    assert '..LiquidatorMode$GT$9serialize' in names[301]
    if api:
        names = {}
        for n,part in ((454,'VaultSummaryApi'),(326,'VaultEquityEntry'),
                       (357,'PerpDexState'),(371,'SubAccountApi')):
            names[n], = [k for k,(b,_) in funcs.items() if part in k and '9serialize' in k and len(b)==n]
    for n,name in names.items():
        body,rs = funcs[name]
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        row = frames[a]
        assert sym['st_size']==len(body)==row['end']-a==n and row['lsda'] is None
        assert v.bp.compare(body,v.va_bytes(exe,a,n),rs)['relocation_qualified']
        helpers = {r['symbol']:funcs[r['symbol'].removeprefix('.text.')] for r in rs if r['kind']==4}
        results[n] = name,body,rs,helpers,row,frame(exe,row,'cie'),frame(exe,row,'fde')
    if api:
        return results
    parent = funcs[params(451)]
    assert parent[1][2]['offset']==165 and parent[1][2]['kind']==4
    return results,parent


def predict(data,fs):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for a,n in SIZES.items():
        assert v.va_bytes(data,a,n)==bytes(n)

    def size(x):
        return fs[x]['end']-x if x in fs else 0

    def refs(x,n):
        assert x not in SIZES and size(x)==n and fs[x]['section']=='.text'
        out = []
        for ins in md.disasm(v.va_bytes(data,x,n),x):
            pc = ins.address+ins.size
            if 'rip' in ins.op_str:
                out.append((ins.address,pc+ins.disp))
            elif ins.mnemonic in ('call','jmp') and ins.operands[0].type==capstone.CS_OP_IMM:
                d = ins.operands[0].imm
                if not x<=d<x+n:
                    out.append((ins.address,d))
        assert pc==x+n
        return out

    def unique(edges,n):
        d, = {d for _,d in edges if size(d)==n}
        return d

    def key(edges,k):
        d, = {d for _,d in edges if d<0x1000000 and v.va_bytes(data,d,len(k))==k}
        return d

    def site(edges,x,i):
        d, = [d for pc,d in edges if pc==x+i]
        return d

    def pointers():
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(data))
        sec = elf.get_section_by_name('.rela.dyn')
        return {a:d for a,k,d in struct.iter_unpack('<QQq',sec.data()) if k==8}

    rel = pointers()
    ro = ELFFile(io.BytesIO(data)).get_section_by_name('.rodata')
    pool = ro.data()
    pairs = [ro['sh_addr']+m.start() for m in re.finditer(b'half_lifemax_slippage',pool)]
    assert len(pairs)==8 and pool.count(b'max_n_depositors')==1
    count = ro['sh_addr']+pool.index(b'max_n_depositors')
    proofs = {}
    for i,(a,(parent,field,sibling)) in enumerate(MODES.items()):
        hi,alt,large,prices,ending,keys = CONTEXT[i]
        h = refs(hi,201)
        assert site(h,hi,90)==parent and v.va_bytes(data,site(h,hi,20),3)==b'hil'
        alternate = refs(alt,291 if i==1 else 233)
        assert unique(alternate,301)==a
        f,s = refs(field,361),refs(sibling,217)
        labels = [key(f,k) for k in (b'x',b'e',b'd')]
        reserve = unique(f,142)
        assert reserve==unique(s,142)==unique(h,142)
        assert [key(s,k) for k in (b'D',b'U')]==[s[1][1],s[0][1]]
        proofs[a] = dict(alternate=alternate,field=f,sibling=s,targets=labels+[unique(s,552)]+[reserve]*4)
        l,p,e = refs(large,876),refs(prices,426),refs(ending,[331,334,426][i])
        k = refs(keys,399 if i==1 else 714)
        if i==1:
            mode = key(k,b'm')
        else:
            mode = site(k,keys,167)
            assert v.va_bytes(data,mode,1)==b'm'
        half = min(pairs,key=lambda d:abs(d-mode))
        slip = half+9
        if i!=1:
            assert [site(k,keys,j) for j in (261,393,474)]==[half,slip,count]
        field_key = unique(h,520)
        assert field_key==unique(l,520)==unique(alternate,520)
        opt = site(l,large,244)
        assert size(opt)==[232,400,232][i]
        number = unique(p,390)
        integer = unique(p,258)
        assert integer==site(l,large,511)
        finish = unique(e,330)
        syntax = site(h,hi,135)
        msg = site(h,hi,143)
        assert v.va_bytes(data,msg,40)==b'internal error: entered unreachable code'
        first = site(h,hi,150)
        panic = site(h,hi,162)
        last,overflow = [d for _,d in e[-2:]]
        assert site(l,large,700)==syntax and site(l,large,779)==panic and site(l,large,870)==overflow
        assert [rel[x] for x in (syntax,panic,overflow)]==[0x5c54800,0x1680e60,0x1681da0]
        for loc,line,col in ((first,664,42),(last,2022,9)):
            assert rel[loc]==0x449ad3 and v.va_bytes(data,rel[loc],59).endswith(b'serde_json/src/ser.rs')
            assert struct.unpack('<QII',v.va_bytes(data,loc+8,16))==(59,line,col)
        targets = [mode,field_key,a,half,opt,slip,number,count,integer,finish,syntax,
                   reserve,msg,first,panic,reserve,last,overflow]
        proofs[parent] = dict(caller=h,large=l,prices=p,ending=e,keys=k,
                              relative={x:rel[x] for x in (first,last,syntax,panic,overflow)},targets=targets)

    middle = proofs[0x44a2430]
    caller = refs(0x3d2efd0,92)
    assert (0x3d2efd0+60,RMP) in caller
    fee = refs(0x44a1410,578)
    lengths = [d for _,d in fee if size(d)==713]
    assert len(set(lengths))==2 and lengths[:2]==lengths[2:]
    m,array = lengths[:2]
    string = unique(caller,1270)
    uint = refs(0x44fb370,133)
    assert string==unique(fee,1270)==unique(middle['field'],1270)==unique(uint,1270)
    integer = unique(uint,626)
    float64 = unique(fee,486)
    grow,reserve = [unique(middle['field'],n) for n in (233,142)]
    for edges in (refs(integer,626),refs(float64,486)):
        assert (unique(edges,233),unique(edges,142))==(grow,reserve)
    mode,half,slip,count = [proofs[0x44a3bd0]['targets'][i] for i in (0,3,5,7)]
    targets = [m,array,mode,string,*middle['targets'][:3],string,half,string,float64,
               slip,string,float64,count,string,integer,grow,reserve]
    proofs[RMP] = dict(caller=caller,fee=fee,uint=uint,targets=targets)
    return proofs



def api_proofs(data,fs):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for a,n in API.items():
        assert v.va_bytes(data,a,n)==bytes(n)

    def edges(a,n):
        assert fs[a]['end']==a+n and fs[a]['section']=='.text'
        result = {}
        for ins in md.disasm(v.va_bytes(data,a,n),a):
            pc = ins.address+ins.size
            if 'rip' in ins.op_str:
                result[ins.address-a] = pc+ins.disp
            elif ins.mnemonic in ('call','jmp') and ins.operands[0].type==capstone.CS_OP_IMM and not a<=ins.operands[0].imm<a+n:
                result[ins.address-a] = ins.operands[0].imm
        assert pc==a+n
        return result

    def string(a,k):
        assert v.va_bytes(data,a,len(k))==k
        return a

    ro = ELFFile(io.BytesIO(data)).get_section_by_name('.rodata')
    pool = ro.data()

    def find(k):
        return [ro['sh_addr']+m.start() for m in re.finditer(k,pool)]

    address = edges(0x2ed8b10,281)
    stake = edges(0x2ed8120,326)
    vote = edges(0x2ed6430,341)
    string(address[59],b'address')
    string(stake[59],b'validator')
    string(stake[97],b'amount')
    string(vote[190],b'quorumReached')
    assert address[76]==stake[76] and stake[158]==vote[79]
    assert address[193]==vote[283]==stake[238]
    assert address[234]==vote[324]==stake[279]==stake[315]
    name = string(address[93],b'name')
    closing = string(vote[244],b'}')
    lock = string(stake[138],b'lockedUntilTimestamp')
    vault, = find(b'vaultAddressleadertvlrelationship')
    leader = vault+len(b'vaultAddress')
    tvl = leader+len(b'leader')
    relkey = tvl+3
    closed, = find(b'isClosed')
    create, = find(b'createTimeMillis')
    copies = find(b'equity')
    assert len(copies)==2
    equity = min(copies,key=lambda x:abs(x-lock))
    # A 55-byte wrapper loading exactly the relationship key via RIP.
    candidates = [x for x,f in fs.items() if f['section']=='.text' and f['end']==x+55]
    hits = [x for x in candidates if x+15+struct.unpack_from('<i',v.va_bytes(data,x+11,4))[0]==relkey]
    relation, = hits
    wrapper = edges(relation,55)
    assert wrapper[8]==relkey and wrapper[44]==vote[283]
    payload = edges(wrapper[20],384)
    assert fs[payload[186]]['end']==payload[186]+581
    common = dict(address=address,stake=stake,vote=vote,wrapper=wrapper,payload=payload,
                  candidates=len(candidates),equity_copies=copies,relative={vote[283]:0x5c54800})
    dyn = ELFFile(io.BytesIO(data)).get_section_by_name('.rela.dyn')
    assert [(a,d) for a,k,d in struct.iter_unpack('<QQq',dyn.data()) if k==8 and a==vote[283]]==[(vote[283],0x5c54800)]
    reserve = vote[324]
    proofs = {}
    for a,caller in ((0x2ed7b10,0x2eb9880),(0x2ed8510,0x2ead5a0)):
        seq = edges(caller,285)
        assert seq[65]==seq[134]==a and reserve==seq[173]==seq[241]==seq[274]
        if a==0x2ed7b10:
            targets = [name,address[113],vault,address[76],leader,address[76],tvl,stake[117],
                       closed,vote[210],relation,create,stake[158],closing,vote[256],vote[283],reserve]
        else:
            targets = [vault,stake[76],equity,stake[117],lock,stake[158],vote[283],reserve,reserve]
        proofs[a] = dict(**common,caller=seq,targets=targets)
    state = edges(0x2f13180,809)
    sibling = edges(0x2f13750,401)
    cap = edges(state[674],55)
    spot = edges(sibling[240],55)
    string(spot[8],b'spotState')
    assert state[570]==sibling[240]
    assert state[746]==sibling[343]==cap[44]==spot[44]==vote[283]
    assert state[792]==sibling[384]==reserve
    assert state[191]==state[327]==stake[117]
    assert sibling[128]==sibling[177]==state[513]==stake[76]
    assert sibling[304]==state[707] and sibling[316]==state[719]==vote[256]
    assert sibling[62]==name and sibling[79]==address[113]
    perp = edges(0x2ec0ff0,648)
    sub = edges(0x2eb4bb0,307)
    assert perp[220]==perp[294]==0x2f13010 and sub[65]==sub[150]==0x2f135d0
    assert perp[333]==sub[195]==reserve
    proofs[0x2f13010] = dict(state=state,cap=cap,caller=perp,relative=common['relative'],
                             targets=[state[176],state[191],cap[8],cap[20],state[130],
                                      state[145],state[746],reserve,reserve])
    proofs[0x2f135d0] = dict(state=state,sibling=sibling,spot=spot,caller=sub,relative=common['relative'],
                             targets=[name,sibling[79],sibling[111],sibling[128],sibling[160],
                                      sibling[177],state[84],state[99],sibling[240],state[707],
                                      state[719],sibling[343],reserve])
    return proofs


def measure(data,fs,a,result,proof):
    name,body,slots,helpers,src,cie,fde = result
    n = len(body)
    row = fs[a]
    assert row['section']=='.text' and row['lsda'] is None and row['end']==a+n
    code = bytearray(body)
    direct = {}
    for r,d in zip(slots,proof['targets'],strict=True):
        i = r['offset']
        assert r['width']==4 and r['addend']==-4 and body[i:i+4]==bytes(4)
        struct.pack_into('<i',code,i,d-a-i-4)
        assert r['kind'] in (2,4,9)
        if r['kind']==9:
            assert d in proof['relative'] and body[i-2:i]==b'\xff\x15'
        if r['kind']==4 and d not in direct:
            assert body[i-1]==0xe8
            b,rs = helpers[r['symbol']]
            t = v.va_bytes(data,d,fs[d]['end']-d)
            mask = v.mask_of(rs)
            diffs = None if len(b)!=len(t) else [j for j in range(len(t)) if j not in mask and b[j]!=t[j]]
            direct[d] = dict(size=len(b),target_size=len(t),body_sha256=v.sha(b),
                             mask=[r['offset'] for r in rs],unmasked_diffs=diffs)
            print('same build',hex(d),len(b),len(t),None if diffs is None else len(diffs))
    code = bytes(code)
    target = v.va_bytes(data,a,n)
    assert target==code and v.masked_hits(data,code,[])==[a]
    before,actual,lits,neg = v.check(data,a,body,slots)
    assert actual==proof['targets'] and lits=={301:3,451:4,804:7,454:7,326:3,357:3,371:5}[n]
    count = n-4*len(slots)
    assert neg==dict(bit_flip_sites=count,bit_flips_rejected=count,
                     reloc_shifts_rejected=len(slots),truncation_rejected=1)
    assert not v.bp.compare(body,v.va_bytes(data,a+1,n),slots)['relocation_qualified']
    for r in slots:
        bad = bytearray(code)
        bad[r['offset']] ^= 1
        assert bad!=target and v.bp.compare(body,bad,slots)['relocation_qualified']
    assert frame(data,row,'cie')==cie
    moved = bytearray(fde)
    struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],a-row['fde']-8)
    assert frame(data,row,'fde')==moved
    print(hex(a),v.sha(body),before['raw_equal_bytes'],count,len(slots),v.sha(code),n,len(cie),len(fde))
    return dict(start=a,end=a+n,symbol=name,slots=slots,proof=proof,helpers=direct,
                source_frame=src,source_fde=fde.hex(),target_frame=row,cie=cie.hex(),placed_fde=moved.hex(),
                object_sha256=v.sha(body),target_body_sha256=v.sha(code),before=before,controls=neg),code


def compare(result_set,data,fs,proofs):
    built,(parent,rels) = result_set
    assert v.masked_hits(data,parent,rels)==[w[0] for w in MODES.values()]
    assert [bytes.fromhex(r['rodata_bytes']) for r in rels if r['rodata_bytes']]==[
        b'm',b'half_life',b'max_slippage',b'max_n_depositors']
    print('parent',v.sha(parent),len(parent),len(rels))
    rows,placed = [],b''
    for a,n in SIZES.items():
        result = built[n]
        _,b,rs = result[:3]
        hits = v.masked_hits(data,b,rs)
        if n==301:
            others = [x for x in hits if x not in MODES]
            assert set(hits)==set(MODES)|{0x27513e0,0x4207110,0x4d72960}
            for x in others:
                t = v.va_bytes(data,x,n)
                assert fs[x]['end']==x+n
                assert b''.join(v.va_bytes(data,x+i+4+struct.unpack_from('<i',t,i)[0],1)
                                for i in (47,87,127))==b'aed'
        elif a in API:
            assert hits==[a]
        elif n==451:
            assert hits==PARENTS
        else:
            assert hits==[RMP]
        row,code = measure(data,fs,a,result,proofs[a])
        row['masked_hits'] = hits
        if n==451:
            for x in PARENTS:
                if a==x:
                    continue
                wrong = bytearray(code)
                for i in (13,16):
                    off = rs[i]['offset']
                    struct.pack_into('<i',wrong,off,proofs[x]['targets'][i]-a-off-4)
                assert wrong!=code and v.bp.compare(b,wrong,rs)['relocation_qualified']
                assert not v.masked_hits(data,wrong,[])
        for other in MODES:
            if other==a or n==451 or a in API:
                continue
            wrong = bytearray(code)
            labels = [r for r in rs if r['rodata_bytes'] in ('78','65','64')]
            for r,d in zip(labels,proofs[other]['targets'][:3],strict=True):
                i = r['offset']
                struct.pack_into('<i',wrong,i,d-a-i-4)
            if a==RMP and other==0x44a2430:
                assert wrong==code
            else:
                assert wrong!=code and v.bp.compare(b,wrong,rs)['relocation_qualified']
                assert not v.masked_hits(data,wrong,[])
        rows.append(row)
        placed += code
    return dict(target_sha256=v.TARGET_SHA256,records=rows),placed


def verify_helpers(data,fs,proofs):
    offsets = {'json-string-writers':{0x25bf330:702,0x46708b0:2106,0x50a3510:3360},
               'sort-reverse':{0x231e050:2354,0x43bd910:16969,0x5963a10:252537},
               'rmp-encode':{0x3d4f6d0:15787,0x3d50270:16791,0x41c6110:23567},
               'wave20-alloc-drop':{0x43bd550:93126}}
    used = {d for x,proof in proofs.items() if x not in PARENTS and x not in API for d in proof['targets'] if d in fs}
    assert used==set().union(*offsets.values())|{0x4199450,0x3d517e0}
    root = Path('research/work-items')
    for packet,table in offsets.items():
        blob = (root/f'RE-002-node115-{packet}-link/linked-code.bin').read_bytes()
        for a,pos in table.items():
            n = fs[a]['end']-a
            b = blob[pos:pos+n]
            assert b==v.va_bytes(data,a,n)
            print('dependency',hex(a),pos,n,v.sha(b))
    risk = root/'RE-007-risk-borrowed-f64'
    r = json.loads((risk/'records.json').read_bytes())['records'][0]
    a = proofs[RMP]['targets'][10]
    assert a==r['start'] and fs[a]['end']==r['end']==a+486
    code = bytearray((risk/'bodies.bin').read_bytes()[:486])
    assert v.sha(code)==r['source_body_sha256']
    grow,reserve = proofs[RMP]['targets'][-2:]
    for slot,d in zip(r['relocations'],[grow,reserve]*2,strict=True):
        i = slot['offset']
        assert slot['kind']==4 and slot['addend']==-4 and code[i:i+4]==bytes(4)
        struct.pack_into('<i',code,i,d-a-i-4)
    assert code==v.va_bytes(data,a,486)
    print('borrowed f64',hex(a),486,v.sha(code))


def windows(doc,placed):
    existing = reg.load()['windows']
    replacements = []
    offset = 0
    for row in doc['records']:
        a = row['start']
        n = SIZES[a]
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+n and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['start']==a and old['end']==a+n
        assert old['target_body_sha256']==row['target_body_sha256']==v.sha(placed[offset:offset+n])
        prior = old['source']
        old_code = Path(prior['path']).read_bytes()[prior['offset']:prior['offset']+n]
        assert v.sha(old_code)==prior['body_sha256']
        raw = sum(i==j for i,j in zip(old_code,placed[offset:offset+n],strict=True))
        print('prior',hex(a),raw,n)
        src = (old['prior_candidate'] if n in (451,454,326,371) else old)['source']
        assert src['body_sha256']==row['object_sha256']==v.sha(
            Path(src['path']).read_bytes()[src['offset']:src['offset']+n])
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=offset,length=n,
                      body_sha256=row['target_body_sha256'])
        w = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                 boundary_basis='Complete .text FDE, two Rust STT_FUNC builds, erased placement and CIE/FDE replay')
        del w['relocations']
        replacements.append(w)
        offset += n
    assert offset==len(placed)
    return replacements


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    print(v.TARGET_SHA256)
    fs = extents(data)
    blind = bytearray(data)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    for a,n in SIZES.items():
        blind[base+a:base+a+n] = bytes(n)
    proofs = predict(bytes(blind),fs)
    proofs.update(api_proofs(bytes(blind),fs))
    del blind
    def run(base,extra):
        built,parent = build(Path('work/v27')/base)
        built.update(build(Path('work/v27')/extra,api=True))
        return compare((built,parent),data,fs,proofs)
    doc,placed = run('a','e')
    second,other = run('b','f')
    files = {'records.json':(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode(),'placed.bin':placed}
    assert placed==other and lib['stable'](doc)==lib['stable'](second)
    verify_helpers(data,fs,proofs)
    replacements = windows(doc,placed)
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            assert lib['stable'](json.loads(saved))==lib['stable'](json.loads(b))
        else:
            assert saved==b
    print('two build pairs, eleven erased writers, 145 fields, 4568 bytes, crossed labels and locations rejected')
    if args.register:
        reg.replace_windows(replacements,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


if __name__=='__main__':
    main()

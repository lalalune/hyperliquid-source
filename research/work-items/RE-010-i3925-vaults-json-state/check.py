"""RE-010 #3925. Place the pretty JSON writer from independent #115 references."""
import argparse
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
parent = runpy.run_path(str(HERE.parent/'RE-010-i3925-vaults-borrowed-parents/check.py'))
v, reg = parent['v'], parent['reg']
extents, frame = parent['extents'], parent['frame']
PACKET = str(HERE.relative_to(v.ROOT))
BIN = 'hl_i3925_b8_json_pretty'
REGIONS = [
    (0x28ba7f0,0x28ba160,0x274cf60,0x28baef0,0x255a640,0x28ba5b0),
    (0x44a7170,0x44a6320,0x3beac00,0x44a7470,0x4610af0,0x44a6f30),
    (0x4d7f660,0x4d7ea60,0x4d6fee0,0x4d7f3b0,0x5061db0,0x4d7f170),
]


def build(out,n):
    release = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in (release/'deps').glob(BIN+'-*.rcgu.o'):
        obj = p.read_bytes()
        if obj.startswith(b'\x7fELF') and not p.name.endswith('.rcgu.o.rcgu.o'):
            for name,b,rs in v.object_relocated_functions(obj):
                funcs[name] = b,rs
    part = 'FollowerOwnership' if n==573 else 'UserState'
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


def predict(data,fdes,region,size):
    start,pretty,signed,record,caller,ownership = region
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True

    def decode(a):
        assert a not in {r[5 if size==573 else 0] for r in REGIONS}
        return cs.disasm(v.va_bytes(data,a,fdes[a]['end']-a),a)

    def calls(a):
        return [(i.address,i.operands[0].imm) for i in decode(a)
                if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM]

    def one(a,n):
        d, = {d for _,d in calls(a) if d in fdes and fdes[d]['end']-d==n}
        return d

    assert one(pretty,520)==one(signed,520)
    assert one(caller,fdes[start]['end']-start)==start and (caller+1005,start) in calls(caller)
    assert fdes[caller]['end']==caller+1886 and fdes[pretty]['end']==pretty+976
    refs = [(i.address,i.address+i.size+i.disp) for i in decode(record)
            if i.mnemonic=='lea' and 'rip' in i.op_str]
    def literal(k):
        dest, = {d for _,d in refs if v.va_bytes(data,d,1)==k}
        return dest

    if size==573:
        peer = {0x28ba5b0:0x274f720,0x44a6f30:0x38b6990,0x4d7f170:0x4d72120}[ownership]
        assert fdes[peer]['end']==peer+552
        assert one(start,573)==ownership
        value = dict(calls(peer))[peer+102]
        assert value==dict(calls(peer))[peer+191] and fdes[value]['end']==value+252
        assert one(peer,142)==one(pretty,142)
        peer_rip = {i.address+i.disp_offset-peer:i.address+i.size+i.disp
                    for i in decode(peer) if 'rip' in i.op_str}
    o,n,vkey,l = map(literal,(b'o',b'n',b'v',b'l'))
    # Same JSON syntax error, unreachable and overflow sequences in the Vault writer.
    rip = {i.address+i.disp_offset-pretty:(i.address,i.address+i.size+i.disp)
           for i in decode(pretty) if 'rip' in i.op_str}
    shared = [rip[k][1] for k in (808,869,876,887,966,972)]
    assert v.va_bytes(data,shared[1],32)==b'internal error: entered unreachable code'[:32]
    key,clock,end,reserve = [one(pretty,n) for n in (520,323 if start==0x44a7170 else 316,330,142)]
    assert fdes[ownership]['end']-ownership==573
    if size==573:
        sub, = [shared[4]-i for i in (24,48,72)
                if v.va_bytes(data,shared[4]-i+8,16)==struct.pack('<QII',59,2032,9)]
        assert peer_rip[407]==shared[0] and peer_rip[535]==shared[5]
        rip[2032] = (None,sub)
        rip[548] = (None,peer_rip[548])
        dests = [literal(b'f'),one(pretty,390),literal(b'b'),value,peer_rip[312],
                 reserve,shared[0],reserve,reserve,reserve,shared[4],shared[5],sub,peer_rip[548]]
        return dict(caller=calls(start),keys=refs,vault_calls=calls(pretty),vault_rip=rip,
                    peer_calls=calls(peer),peer_rip=peer_rip,targets=dests)
    if size==702:
        dests = [o,key,ownership,n,one(signed,252),vkey,key,clock,l,key,clock,end,
                 *shared[:4],*[reserve]*4,*shared[4:]]
    else:
        number = one(signed,474)
        assert (signed+479,number) in calls(signed)
        dests = [o,key,ownership,n,key,number,vkey,key,clock,l,key,clock,end,
                 *shared[1:4],*[reserve]*5,*shared[4:]]
    return dict(caller=calls(caller),keys=refs,vault_calls=calls(pretty),
                signed_calls=calls(signed),vault_rip=rip,targets=dests)


def evaluate(data,fdes,region,result):
    name,body,slots,helpers,src,cie,fde = result
    size = len(body)
    a = region[5 if size==573 else 0]
    row = fdes[a]
    assert row['end']==a+size and row['lsda'] is None
    hits = v.masked_hits(data,body,slots)
    if size==573:
        assert len(hits)==15 and a in hits
    else:
        assert hits==[r[0] for r in REGIONS if fdes[r[0]]["end"]-r[0]==size]
    target = v.va_bytes(data,a,size)
    text = v.TextView(data)
    blind = bytearray(data)
    base = data.index(text.blob)-text.va
    for r in slots:
        p = base+a+r['offset']
        assert blind[p:p+4]!=bytes(4)
        blind[p:p+4]=bytes(4)
    proof = predict(blind,fdes,region,size)
    assert proof==predict(data,fdes,region,size)
    # Resolve indirect slots and both rustc source locations in the authenticated ELF.
    shared = {k:proof['vault_rip'][k][1] for k in (808,876,887,966,972)}
    locations = [(966,2022,9)]
    if size==573:
        shared = {k:proof['vault_rip'][k][1] for k in (808,966,972,2032,548)}
        locations.append((2032,2032,9))
    else:
        locations.append((876,664,42))
        if size==755:
            del shared[808]
    with v.TARGET.open('rb') as stream:
        rela = ELFFile(stream).get_section_by_name('.rela.dyn').data()
    targets = {}
    for addr,info,addend in struct.iter_unpack('<QQq',rela):
        if addr in shared.values():
            assert info==8 and addr not in targets
            targets[addr] = addend
    assert set(targets)==set(shared.values())
    indirect = [targets[shared[o]] for o in (808,887,972) if o in shared]
    sizes = [121,25] if size==573 else [121,18,25][-len(indirect):]
    assert [fdes[d]['end']-d for d in indirect]==sizes
    if size==573:
        assert targets[shared[548]] in fdes
    for o,line,col in locations:
        loc = shared[o]
        assert struct.unpack('<QII',v.va_bytes(data,loc+8,16))==(59,line,col)
        assert v.va_bytes(data,targets[loc],59).endswith(b'/serde_json/src/ser.rs')
    proof['relative'] = {hex(k):hex(q) for k,q in targets.items()}
    print('RELATIVE',proof['relative'])
    code = bytearray(body)
    callees = {}
    for r,d in zip(slots,proof['targets'],strict=True):
        pos = r['offset']
        assert r['addend']==-4 and code[pos:pos+4]==bytes(4)
        assert r['kind']==2 or (r['kind']==4 and code[pos-1]==0xe8) or (r['kind']==9 and (code[pos-2:pos]==b'\xff\x15' or code[pos-3:pos]==b'\x48\x8b\x2d'))
        struct.pack_into('<i',code,pos,d-a-pos-4)
        if r['kind']==4 and hex(d) not in callees:
            b,rs = helpers[r['symbol']]
            t = v.va_bytes(data,d,fdes[d]['end']-d)
            diff = None if len(b)!=len(t) else [i for i in range(len(b)) if b[i]!=t[i] and i not in v.mask_of(rs)]
            callees[hex(d)] = dict(size=len(b),target_size=len(t),object_sha256=v.sha(b),
                target_sha256=v.sha(t),slots=[s['offset'] for s in rs],unmasked_diffs=diff)
            print('helper',hex(d),len(b),len(t),diff)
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
    print('zeroed operands, two builds, all wrong destinations rejected',neg)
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
    ap.add_argument('dirs',nargs=4,type=Path)
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    assert len({d.resolve() for d in args.dirs})==4
    builds = {}
    for n,x,y in [(702,*args.dirs[:2]),(755,*args.dirs[2:]),(573,*args.dirs[2:])]:
        builds[n] = build(x,n)
        assert builds[n]==build(y,n)
    records = []
    placed = b''
    windows = []
    existing = reg.load()['windows']
    for a,region in [(r[i],r) for i in (0,5) for r in REGIONS]:
        size = fdes[a]['end']-a
        item,code = evaluate(data,fdes,region,builds[size])
        records.append(item)
        source = dict(path=PACKET+'/body.bin',encoding='binary',offset=len(placed),body_sha256=v.sha(code))
        placed += code
        if size==702:
            prior = HERE.parent/'RE-001-i3925-vaults-user-state-json'
            body = builds[size][1]
            assert (prior/'bodies.bin').read_bytes()[:size]==body
            old, = [w for w in existing if w['target']=='node115' and w['start']==a]
            if old['source']['path']==PACKET+'/body.bin':
                old = old['prior_candidate']
            assert old['component']=='vaults' and old['end']==a+size and old['id']=='node115-i3925-p01-28ba7f0'
            assert old['evidence']==str(prior.relative_to(v.ROOT)/'census.json')
            assert old['source']['body_sha256']==v.sha(body) and old['target_body_sha256']==v.sha(code)
            w = dict(old,prior_candidate=old,placement_evidence=PACKET+'/records.json',source=source,
                     boundary_basis='Complete #115 FDE, two Rust builds equal the original object, raw placement in RE-010-i3925-vaults-json-state/records.json')
            del w['relocations']
        elif size==573:
            old, = [w for w in existing if w['target']=='node115' and w['start']==a]
            if old['source']['path']==PACKET+'/body.bin':
                old = old['prior_candidate']
            assert old['id']==f'node115-i3925-b8-vaults-{a:x}' and old['component']=='vaults'
            assert old['end']==a+size and old['source']['body_sha256']==v.sha(builds[size][1])
            assert old['target_body_sha256']==v.sha(code)
            w = dict(old,prior_candidate=old,placement_evidence=PACKET+'/records.json',source=source,
                     boundary_basis='Complete #115 FDE, original object reproduced, parent-selected raw placement in RE-010-i3925-vaults-json-state/records.json')
            del w['relocations']
        else:
            w = dict(id=f'node115-i3925-vaults-json-{a:x}',component='vaults',target='node115',start=a,end=a+size,
                     label=f'Vault user state JSON pretty writer o/n/v/l ({hex(a)})',target_body_sha256=v.sha(code),
                     source=source,source_kind='first-party clean-room rebuild',evidence=PACKET+'/records.json',
                     boundary_basis='Complete node #115 .text FDE, two rustc 1.95.0 builds, independent JSON and msgpack xrefs, unique raw hit')
        for other in existing:
            if other['target']=='node115' and other['id']!=w['id']:
                assert other['end']<=a or other['start']>=w['end'],other['id']
        windows.append(w)
    files = {'records.json':(json.dumps(dict(target_sha256=v.TARGET_SHA256,records=records),indent=1, sort_keys=True)+'\n').encode(),
             'body.bin':placed,'object.bin':builds[702][1]+builds[755][1]+builds[573][1]}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            assert stable(json.loads(saved))==stable(json.loads(b))
        else:
            assert saved==b
    if args.register:
        reg.upsert_windows(windows,shard='research/byte-windows/vaults-p01.json',
                           evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files if k!='object.bin'})


if __name__=='__main__':
    main()

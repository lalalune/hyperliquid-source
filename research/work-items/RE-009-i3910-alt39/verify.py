#!/usr/bin/env python3
"""Reconstruct five existing Foundation helpers used by the Storage archive readers."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
from struct import iter_unpack, unpack_from, pack_into
import sys

import capstone as cs

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root',type=Path,default=HERE.parents[2])
parser.add_argument('--export',type=Path,help='emit a fresh replay to this directory')
parser.add_argument('--propose',type=Path,help='write a separate proposed registry delta')
args = parser.parse_args()
root = args.root.resolve()
sys.path.insert(0,str(root/'tools'))
import unwind_compare_115 as u
from byte_progress import compare
from inputs import BASE, CENSUS, PACKET, NODE, ROOTS, FIX, OPTIONAL, BLOB, VISIT, DROP
from inputs import sha, canon, compiler, require, objects, system
from predict import Search, calls
from drop_proof import layout,corroborate

FIRST = '96357cc2ca38fecd1877074fa8412b169560e7578ba6e1a501f224a95bc51899'
FROZEN = '0da905368b9c3e00c7ee26294d6d1661fd44c395da79cfe85ea85b53d79e2c90'
PRIOR = 'a8a36b82bcf4dbb2c9e0ca83ef7e95a91d68820fd1fb619bffc0d5de4fc72437'
EDGES = BASE/'RE-009-i3910-storage-integration/edges.tsv'


def emit(name,data):
    if args.export:
        args.export.mkdir(parents=True,exist_ok=True)
        (args.export/name).write_bytes(data)
    else:
        require((HERE/name).read_bytes()==data,'replay '+name)
    print('EXPORT' if args.export else 'PASS',name,sha(data))


def rejection(label,prefix,fn):
    try:
        fn()
    except ValueError as e:
        require(str(e).startswith(prefix),'bad rejection '+str(e))
        print('REJECT',label,'-',e)
        return
    raise ValueError('accepted corrupt '+label)


def controls(s,system_rows,initial,plan):
    pos = int(plan['tables'][hex(BLOB)]['base'],16)-s.ro+900
    buf = s.buf
    s.buf = buf[:pos]+bytes([buf[pos]^1])+buf[pos+1:]
    rejection('one bad entry after split','complete .rodata switch',lambda:s.switch(BLOB))
    s.buf = buf
    require(s.switch(BLOB)[201]==pos+s.ro,'switch restored')
    p = int(plan['destructor']['peers'][0],16)
    old = s.refs(p)[97]
    s.refs(p)[97] = old+8
    rejection('one of 56 discordant deallocations','drop release slot',s.destructor)
    s.refs(p)[97] = old
    peers = s.bytes_peers()
    slot = s.refs(peers[0])[169]
    v = s.rel.pop(slot)
    rejection('missing numeric slot','live GOT target',lambda:s.shared(BLOB,peers))
    s.rel[slot] = v
    p = int(plan['visitor']['inner'],16)
    x = s.refs(p)[5378]
    wrong = initial['visitor']['tables']
    wrong_sibling = next(row['siblings'][0] for row in wrong.values() if row['siblings'])
    s.refs(p)[5378] = int(wrong_sibling[0],16)
    rejection('signed instead of system vector sibling','system error formatter family',
              lambda:s.correction(system_rows,initial))
    s.refs(p)[5378] = x
    table = int(plan['visitor']['table'],16)
    v = s.expected.pop(table)
    rejection('missing SystemTxWire Expected','system error formatter family',
              lambda:s.correction(system_rows,initial))
    s.expected[table] = v
    require(s.correction(system_rows,initial)[1]==plan,'system restored')
    other = int(plan['bytes']['alternative'],16)
    loc = next((item['start'],item['offset']) for rows in plan['map'].values()
               for key,users in rows.items() if key==hex(other) for item in users)
    p,k = int(loc[0],16),loc[1]
    s.refs(p)[k] = 0
    string = next(int(f['destination'],16) for f in plan['placements'][hex(BLOB)]['assigned']
                  if f['offset']==1489)
    rejection('remove only other Bytes map use','distinct live map entries',lambda:s.maps(peers,string))
    s.refs(p)[k] = other


def blind(c,t,sysrows,fill):
    data = bytearray((root/u.TARGET).read_bytes())
    require(sha(data)==NODE==u.SHA256,'Linux x86-64 #115 input')
    text, = [r for r in u.sections(data) if r['name']=='.text']
    for a,(n,_) in ROOTS.items():
        start = a-text['address']+text['offset']
        require(text['offset']<=start<=text['offset']+text['size']-n,'text bounds')
        data[start:start+n] = bytes([fill])*n
    image = u.Image(bytes(data),u.TARGET_NAMES)
    del data
    for a,(n,_) in ROOTS.items():
        require(image.body(a,n)==bytes([fill])*n,'missing redaction')
        del image.fdes[a]
    graph = layout(HERE,c)
    search = Search(image,c,t)
    bodies,initial = search.run()
    require(sha(canon(initial))==FIRST,'initial prediction')
    first = bodies[VISIT]
    bodies[VISIT],plan = search.correction(sysrows,initial)
    require(sha(canon(plan))==FROZEN,'corrected prediction')
    proof = corroborate(root,image,search.md,graph,plan)
    print('PASS all five bodies withheld',hex(fill),'initial',FIRST,'corrected',FROZEN)
    # Controls mutate the search index. Freeze both records before fault injection.
    initial,plan = json.loads(canon(initial)),json.loads(canon(plan))
    if fill==0xcc:
        controls(search,sysrows,initial,plan)
    Search.refs.cache_clear()
    Search.match.cache_clear()
    return bodies,first,initial,plan,proof


def encode_frame(frame):
    return json.loads(canon({k:frame[k].hex() if isinstance(frame[k],bytes) else frame[k]
                             for k in u.FIELDS}))


def function(image,md,a):
    return calls(md,image.body(a,image.fdes[a]['end']-a),a)


def ledger(image,md):
    hits = []
    with (root/EDGES).open() as f:
        for r in csv.DictReader(f,delimiter='\t'):
            if r['target'] in map(hex,ROOTS):
                a = int(r['start'],16)
                k = int(r['field'],16)-a
                actual = function(image,md,a)[k]
                require(actual['pc']==r['pc'] and actual['destination']==r['target']==r['address']
                        and actual['op']==r['instruction']=='call' and r['mode']=='branch',
                        'incoming direct call')
                hits.append(dict(start=hex(a),lane=r['lane'],**actual))
    require({r['destination'] for r in hits}==set(map(hex,ROOTS)) and
            Counter(r['lane'] for r in hits)=={'storage':3,'dependency':2},'incoming scope')
    return hits


def section(image,k):
    r = image.secs[k]
    return image.data[r['offset']:r['offset']+r['size']]


def unwind_plt(image,dest):
    off = dest-image.secs['.plt']['address']
    code = section(image,'.plt')
    require(off>=0 and code[off:off+2]==b'\xff\x25','PLT jump')
    slot = dest+6+unpack_from('<i',code,off+2)[0]
    symbol, = [info>>32 for s,info,v in iter_unpack('<QQq',section(image,'.rela.plt'))
               if s==slot and info&0xffffffff==7 and v==0]
    index = unpack_from('<I',section(image,'.dynsym'),24*symbol)[0]
    require(section(image,'.dynstr').startswith(b'_Unwind_Resume\0',index),'PLT symbol')
    return dict(function=hex(dest),slot=hex(slot),symbol='_Unwind_Resume')


def sequence(image,md,placed):
    # Fixed visitor handles a failing u8 differently inside vs after the
    # required 20 positions. The final fill and drop paths are distinct.
    fn = int(placed[439]['destination'],16)
    require(image.fdes[fn]['end']-fn==681,'fixed SeqAccess visitor')
    rows = {}
    def check(a,expected):
        body = image.body(a,image.fdes[a]['end']-a)
        ins = {i.address-a:i for i in md.disasm(body,a)}
        rows[hex(a)] = []
        for at,op in expected.items():
            i = ins[at]
            if isinstance(op,tuple):
                require(i.mnemonic==op[0] and i.operands[0].imm==a+op[1],'branch '+hex(i.address))
            else:
                require(i.mnemonic+' '+i.op_str==op,'instruction '+hex(i.address))
            rows[hex(a)].append(dict(offset=at,op=i.mnemonic+' '+i.op_str,raw=i.bytes.hex()))
    check(fn,{80:'cmp ebp, -1',83:('je',462),120:('je',340),232:'cmp cl, 9',235:('jne',359),
              247:'cmp r12, 0x14',251:('jne',80),257:'cmp ebp, -1',265:('je',629),
              271:'mov dword ptr [r15 + 8], ebp',306:('je',434),441:('jmp',606),
              568:'cmp eax, 9',571:('je',666),573:'cmp eax, 6',576:('ja',629),
              604:'jmp rax',614:('jmp',629),619:('je',629),645:'mov byte ptr [rbx], 9',
              666:'mov esi, 0x15'})
    check(FIX,{438:('call',fn-FIX),466:'cmp al, 9',492:'mov ebp, dword ptr [rsp + 0x80]',
               499:'test ebp, ebp',504:('je',1510),510:'sub ebx, ebp',518:'mov byte ptr [rsp], 4'})
    links = function(image,md,fn)
    require(links[63]['destination']==links[559]['destination'] and
            links[343]['destination']==links[437]['destination']==placed[953]['destination'] and
            links[473]['destination']==links[675]['destination'],'sequence helpers')
    start = int(links[593]['destination'],16)
    entries = [start+v-fn for v in unpack_from('<7i',section(image,'.rodata'),
                                               start-image.secs['.rodata']['address'])]
    require(entries==[606,606,629,629,629,616,616],'error release switch')
    return dict(sites=rows,extra_probe_errors=entries)


def alternatives(a,data,truth,plan,actual):
    choices = {}
    if a in (FIX,BLOB):
        choices['wrong table segment'] = (201,int(actual[135]['destination'],16))
        for delta in (-8,8):
            choices['numeric neighbor '+str(delta)] = (167,int(actual[167]['destination'],16)+delta)
    if a==BLOB:
        choices['reuse second map'] = (304,int(plan['bytes']['alternative'],16))
        for k,key in [(1466,'compiler_siblings'),(2061,'value_result')]:
            for v in plan['drop_error'][hex(a)][key]:
                choices['other drop '+v] = (k,int(v,16))
    if a==OPTIONAL:
        choices['Option<Bytes>'] = (169,BLOB)
    if a==VISIT:
        for table in json.loads((HERE/'initial.json').read_bytes())['visitor']['tables']:
            choices['signed visitor '+table] = (39,int(table,16))
    if a==DROP:
        choices['next GOT slot'] = (97,int(actual[97]['destination'],16)+8)
    rejected = {}
    for label,(k,q) in choices.items():
        wrong = bytearray(data)
        pack_into('<i',wrong,k,q-(a+k+4))
        result = compare(wrong,truth,[])
        require(not result['raw_equal'],'alternative '+label)
        rejected[label] = dict(offset=k,destination=hex(q),comparison=result)
    return rejected


def verify(c,t,sysrows,result):
    bodies,first,initial,plan,proof = result
    raw = (root/u.TARGET).read_bytes()
    require(sha(raw)==NODE,'comparison target')
    image = u.Image(raw,u.TARGET_NAMES)
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail = True
    prior = (HERE/'previous.json').read_bytes()
    require(sha(prior)==PRIOR,'prior owner snapshots')
    old = json.loads(prior)
    require([r['start'] for r in old]==list(ROOTS),'prior order')
    census = json.loads((root/CENSUS/'census.json').read_bytes())
    edges = ledger(image,md)
    checks = Counter()
    data = bytearray()
    records = []
    for row in old:
        a = row['start']
        n = ROOTS[a][0]
        truth = image.body(a,n)
        source = c[a]['raw']
        placed = bodies[a]
        owner = 'rust-core' if a==DROP else 'vendored-crates'
        require(row['component']=='foundation' and row['dependency']==owner and row['target']=='node115'
                and row['end']==a+n==image.fdes[a]['end'] and row['target_body_sha256']==sha(truth),
                'ownership and extent')
        mode = row['relocations']
        require(mode['path']==str(CENSUS/'census.json') and row['source']==dict(
                path=str(CENSUS/'bodies.bin'),length=n,offset=c[a]['offset'],encoding='binary',
                body_sha256=sha(source)),'prior source')
        masks = census
        for key in mode['pointer']:
            masks = masks[key]
        require([(m['offset'],m['type'],m['addend']) for m in masks]==c[a]['fields'],'prior fields')
        before = compare(source,truth,masks)
        after = compare(placed,truth,[])
        require(before['relocation_qualified'] and not before['raw_equal'] and
                after['raw_equal'] and placed==truth,'placed comparison '+hex(a))
        observed = function(image,md,a)
        refs = plan['placements'][hex(a)]['assigned']
        require({k:r['destination'] for k,r in observed.items()}==
                {f['offset']:f['destination'] for f in refs},'all and only observed links')
        frame = encode_frame(image.frame(a))
        if a==DROP:
            peers = plan['destructor']['peers']
            require(all(encode_frame(image.frame(int(q,16)))==frame for q in peers),'drop peer frame')
            require(layout(HERE,c)['retained']['roots']['drop']['object_frame']==frame,
                    'complete TransactionWire compiler frame')
            origin = 'layout.o and eight disjoint node copies'
        else:
            compiled = sysrows['roots']['deserialize'] if a==VISIT else t[a]['row']
            require(compiled['object_frame']==frame,'exact compiler frame')
            origin = compiled['object']
        alt = alternatives(a,placed,truth,plan,observed)
        if a==FIX:
            extra = sequence(image,md,observed)
            unwind = unwind_plt(image,int(observed[2045]['destination'],16))
        if a==BLOB:
            require(unwind==unwind_plt(image,int(observed[2127]['destination'],16)),'shared PLT')
        if a==VISIT:
            failed = compare(first,truth,[])
            require(not failed['raw_equal'] and set(failed['raw_difference_offsets']).issubset(range(39,43))
                    and compare(first,truth,masks)['relocation_qualified'],'unmasked type control')
            print('REJECT initial signed type',failed['raw_difference_offsets'],'prior mask would pass')
        for i in range(n):
            changed = bytearray(placed)
            changed[i] ^= 1
            require(not compare(changed,truth,[])['raw_equal'],'body byte sensitivity')
            checks['byte_flips_rejected'] += 1
        for f in refs:
            changed = bytearray(placed)
            pack_into('<i',changed,f['offset'],f['displacement']+1)
            require(not compare(changed,truth,[])['raw_equal'] and
                    compare(changed,truth,masks)['relocation_qualified'],'operand sensitivity')
            checks['field_shifts_hidden_by_old_masks'] += 1
        checks.update(windows=1,prior_raw_equal_bytes=before['raw_equal_bytes'],exact_bytes=n,
                      prior_mask_bytes=before['relocation_bytes'],fields=len(refs),
                      alternatives_rejected=len(alt),compiler_frames=1)
        shard = 'dep-rust-core-02' if a==DROP else 'dep-vendored-crates-06'
        records.append(dict(id=row['id'],start=a,end=a+n,length=n,component='foundation',dependency=owner,
                           owner_shard='research/byte-windows/'+shard+'.json',source_offset=len(data),
                           compiler_symbol=sysrows['roots']['deserialize']['symbol'] if a==VISIT else proof['compiler'] if a==DROP else c[a]['symbol'],
                           prior_comparison=before,placed=after,relocations=[],observed=list(observed.values()),
                           frame=frame,frame_basis=origin,compiler_sha256=sha(source),
                           source_body_sha256=sha(placed),target_body_sha256=sha(truth),rejected=alt))
        data.extend(placed)
        print('PASS',hex(a),before['raw_equal_bytes'],'=>',n,'exact,',len(refs),'fields',sha(placed))
    require(checks==dict(windows=5,prior_raw_equal_bytes=4924,prior_mask_bytes=324,exact_bytes=5227,
                         fields=81,alternatives_rejected=23,compiler_frames=5,byte_flips_rejected=5227,
                         field_shifts_hidden_by_old_masks=81),'summary '+str(checks))
    print('PASS',json.dumps(checks,sort_keys=True))
    report = dict(work_item=PACKET.name,target_sha256=NODE,summary=dict(checks),records=records,incoming=edges,
                  prediction_sha256=FROZEN,initial_sha256=FIRST,initial_signed_comparison=failed,
                  previous_sha256=PRIOR,placed_sha256=sha(data),fixed_sequence=extra,unwind=unwind,transaction_drop=proof)
    emit('placed.bin',bytes(data))
    emit('comparison.json',canon(report))
    if args.propose:
        propose(old,records)


def propose(previous,records):
    windows = []
    for row,r in zip(previous,records,strict=True):
        a = r['start']
        source = dict(path=str(PACKET/'placed.bin'),offset=r['source_offset'],length=r['length'],
                      encoding='binary',body_sha256=r['source_body_sha256'])
        extra = {VISIT:'SystemTxWire via both vector branches. Prior TransactionSignedWire label rejected.',
                 BLOB:'Separate live map specialization assumed from both disjoint pairs.',
                 DROP:'SystemTxWire vector names TransactionWire. Independent retained wire layout and eight peers.'}
        basis = 'Complete #115 FDE and compiler body. Five roots withheld. '+extra.get(
            a,'Independent decoder graph and table evidence.')
        new = dict(row,source=source,evidence=str(PACKET/'comparison.json'),prior_candidate=row,
                   source_kind='Rust compiler section linked using disjoint code and data',boundary_basis=basis)
        del new['relocations']
        if a==VISIT:
            new['label'] = 'SystemTxWire::deserialize::<U8Deserializer<rmp_serde::decode::Error>> (0x2d23580)'
        if a==DROP:
            new['label'] = 'core::ptr::drop_in_place::<node115_archive_block::transaction::TransactionWire> (0x5b1ccc0)'
        windows.append(new)
    pins = {}
    for file in ('previous.json','objects.json','system.json','layout.json','initial.json','prediction.json',
                 'comparison.json','placed.bin'):
        d = args.export if args.export and file not in ('previous.json','objects.json','system.json','layout.json') else HERE
        pins[str(PACKET/file)] = sha((d/file).read_bytes())
    args.propose.write_text(json.dumps(dict(windows=windows,data_windows=[],evidence_sha256=pins),
                                       indent=2)+'\n', encoding="utf-8")
    print('PASS proposed five existing owners with complete priors',sha(args.propose.read_bytes()))


def main():
    print('node #115',NODE,'Python',sys.version.split()[0],'Capstone',cs.__version__)
    c = compiler(root)
    t = objects(HERE,c)
    graph = system(HERE)
    result = blind(c,t,graph,0)
    require(blind(c,t,graph,0xcc)==result,'redaction sensitivity')
    emit('initial.json',canon(result[2]))
    emit('prediction.json',canon(result[3]))
    verify(c,t,graph,result)


if __name__=='__main__':
    main()

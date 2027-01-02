"""Compare the fixed disjoint forecast with node #115, then challenge it."""
import argparse
from relationship import *
from lineage import lineage

PREFIX=ROOT/'RE-009-i3910-defaultpeer42'
FREEZE='f24bc6a02624b48d4ba1ce185bfdbdaa8cca89decd92336d3a004e92d8a3437a'
OLD='ce637e93722cc6a2f276ece3e727333f732b9ed59c7bb2bd0d023d5552ebfe74'
PROOF='fdba78fdf0a01cc291c10af434339ab0822b3244d8823b31ad66c8e36ab1a92c'


def identical(x,y):
    check(x==y,'bytes disagree')


def diff(x,y):
    return [[n,a,b]for n,(a,b)in enumerate(zip(x,y,strict=True))if a!=b]


def reject(fn,label):
    try:
        fn()
    except ValueError as err:
        return [label,str(err)]
    raise ValueError('accepted incorrect '+label)


def read_source(old,target,fields):
    ref=old['source']
    k=ref['offset']
    raw=Path(ref['path']).read_bytes()[k:k+535]
    check(ref['encoding']=='binary'and ref['length']==535 and sha(raw)==ref['body_sha256'],'previous bytes')
    check(old['target']=='node115' and old['end']-old['start']==535 and
          sha(target)==old['target_body_sha256'],'previous digest')
    spec=old['relocations']
    rel=json.loads(Path(spec['path']).read_bytes())
    for k in spec['pointer']:
        rel=rel[k]
    masks=sorted((item['offset'],item['width'])for item in rel)
    check(set(masks)<={(k,4)for k in fields} and len(set(masks))==len(masks) and
          u.same_code(raw,masks,target),'old masks')
    return dict(prior_differences=diff(raw,target),prior_masks=masks,prior_matches=535-len(diff(raw,target)))


def frame_data(obj,node):
    check(u.differences(obj,node)==[] and obj['sites']==node['sites'],'frame program')
    return {k:node[k].hex() if isinstance(node[k],bytes)else node[k]for k in (*u.FIELDS,'sites')}


def unwind(t,p,rec,o):
    frame=rec['frame']
    raw=t.frame(p)
    valid=frame_data(o.frame(5,0),raw)
    check((raw['fde'],raw['cie_va'])==(frame['fde'],frame['cie']),'FDE/CIE placement')
    at=t._offset('.eh_frame_hdr',frame['row'])
    identical(t.data[at:at+8],bytes.fromhex(frame['index']))
    fde=t._record_bytes(frame['fde'])
    attempts=[]
    for hyp in frame['boundary_hypotheses']:
        at=t._offset('.gcc_except_table',hyp['lsda'])
        observed=t.data[at:at+48]
        attempts.append(dict(position=hyp['lsda'],fde_diff=diff(bytes.fromhex(hyp['fde']),fde),
                             lsda_diff=diff(bytes.fromhex(frame['section']),observed)))
    check([a['position']for a in attempts if not a['fde_diff']and not a['lsda_diff']]==[raw['lsda_va']],
          'FDE and LSDA placement')
    chosen,=[a for a in frame['boundary_hypotheses'] if a['lsda']==raw['lsda_va']]
    body=bytes.fromhex(chosen['fde']+frame['index']+frame['section'])
    at=t._offset('.gcc_except_table',raw['lsda_va'])
    observed=fde+bytes.fromhex(frame['index'])+t.data[at:at+48]
    identical(body,observed)
    check(len(body)==108,'metadata bytes')
    for i in range(len(body)):
        reject(lambda:identical(observed,body[:i]+bytes([body[i]^1])+body[i+1:]),'metadata')
    return dict(compiler=valid,lsda=raw['lsda_va'],trials=attempts)


def helpers(t,e,orig,o,m):
    drop,idx={194:(o,18),175:(orig,18),180:(m,16)}[e['cleanup_size']]
    info={}
    for key,obj,sec in [('outer',m,10),('inner',o,10),('shim',o,12),('setter',o,3),
                        ('copy',o,14),('cleanup',drop,idx)]:
        q=e[key]
        raw=t.body(q,len(obj.section(sec)))
        identical(mask(raw,obj.relocations(sec)),obj.section(sec))
        of,nf=obj.frame(sec,0),t.frame(q)
        extra=[]
        if q==0x5be8ba0:
            check(u.differences(of,nf)==['cfa'] and nf['cfa']==of['cfa']+bytes(4),'control CFI dissent')
            extra=[of['cfa'].hex(),nf['cfa'].hex()]
            of=dict(of,cfa=of['cfa']+bytes(4))
        info[key]=dict(start=q,extra_cfa=extra,body_sha256=sha(raw),section=sec,object_size=len(obj.section(sec)),
                       frame=frame_data(of,nf))
    return info


def reveal(t,plan,previous,orig,o,m):
    log={}
    placed=bytearray()
    dissent={k:n for k,n in zip(CONTROLS,(20,8,8,8))}
    bits=flips=0
    for p in TARGETS:
        rec=plan['records'][hex(p)]
        predicted=bytes.fromhex(rec['body']['body'])
        real=t.body(p,535)
        check(t.fdes[p]['end']==p+535 and sha(predicted)==rec['body']['sha256'],'extent')
        fields=rec['body']['fields']
        actual=[]
        for f in fields:
            k=f['offset']
            word=real[k:k+4]
            check(word.hex()==f['word'] and p+k+4+i32(word)==f['target'],'external placement')
            actual.append([k,word.hex(),p+k+4+i32(word)])
        disagreement=diff(predicted,real)
        other=mask(real,m.relocations(5))==m.section(5)
        check(len(disagreement)==dissent.get(p,0) and other==(dissent.get(p)==8),'alternate scheduling')
        data=dict(start=p,end=p+535,fields=actual,new_differences=disagreement,other_schedule=other,
                  unplaced_matches=535-len(diff(o.section(5),real)),target_body_sha256=sha(real),
                  frame=unwind(t,p,rec,o),helpers=helpers(t,rec['evidence'],orig,o,m))
        if p in PEERS:
            old=one_old(previous,p)
            data.update(read_source(old,real,o.relocations(5)))
            check(len(data['prior_masks'])==16-PEERS.index(p),'former count')
            identical(real,predicted)
            data.update(id=old['id'],source_offset=len(placed),source_length=len(predicted),
                        source_body_sha256=sha(predicted),raw_equal_bytes=535,relocations=[])
            placed.extend(predicted)
            for k in range(535):
                reject(lambda:identical(real,predicted[:k]+bytes([predicted[k]^1])+predicted[k+1:]),'raw')
                flips+=1
            for f in fields:
                for bit in range(32):
                    broken=bytearray(predicted)
                    broken[f['offset']+bit//8]^=1<<(bit%8)
                    reject(lambda:identical(real,broken),'relocation')
                    bits+=1
        log[hex(p)]=data
    check(flips==1070 and bits==1024,'negative count')
    return dict(target_sha256=NODE,prediction_sha256=FREEZE,records=log,code_flips=flips,
                field_flips=bits,metadata_flips=108*len(TARGETS)),bytes(placed)


def one_old(previous,p):
    x,=[r for r in previous if r['start']==p]
    return x


def controls(s,t,plan,r,orig,o,m):
    rows=[]
    ambiguous=[]
    alternatives={}
    for p in TARGETS:
        row=plan['records'][hex(p)]['frame']
        for sec,q in [('.text',p),('.eh_frame',row['fde']),('.eh_frame_hdr',row['row']),
                      ('.gcc_except_table',row['gap'][0])]:
            rows.append(reject(lambda:s.get(sec,q,1),'hidden '+sec+' '+hex(q)))
    def alter(sec,q,fn,label):
        pos=q-s.base[sec]
        buf=s.parts[sec]
        try:
            buf[pos]^=1
            s.refs.cache_clear()
            rows.append(reject(fn,label))
        finally:
            buf[pos]^=1
            s.refs.cache_clear()
    for q,k in [(LEGACY,353),(AUX,403),(DEC,717),(r['force'],246)]:
        alter('.text',q+k,lambda:route(s,t,plan),'gate '+hex(q+k))
    alter('.data',r['cell']+8,lambda:route(s,t,plan),'initial state')
    parts=ingredients(s,orig,o,m)
    for p in PEERS:
        rec=plan['records'][hex(p)]
        e=rec['evidence']
        def solve():
            return bind(s,o,p,ingredients(s,orig,o,m))
        for name,k in [('adapter_table',24),('adapter_table',32),('outer_loc',0),('inner_table',24),
                       ('inner_table',32),('static_table',8),('once_slot',0),('unwrap',0),
                       ('panic_location',0)]:
            slot=e[name]+k
            old=s.dyn[slot]
            try:
                s.dyn[slot]=old+1
                rows.append(reject(solve,hex(p)+' '+name+'+'+str(k)))
            finally:
                s.dyn[slot]=old
        # Swapping two byte-identical setter destinations leaves this callback invariant.
        i=e['inner_table']
        for z in (24,32):
            check(s.dyn[i+z] in (e['copy'],e['setter']),'setter role')
        s.dyn[i+24],s.dyn[i+32]=s.dyn[i+32],s.dyn[i+24]
        try:
            swap,info=solve()
            check(encode(o,p,swap)==rec['body'] and info['setter']==e['copy'],'twin invariance')
            ambiguous.append([p,e['setter'],e['copy']])
        finally:
            s.dyn[i+24],s.dyn[i+32]=s.dyn[i+32],s.dyn[i+24]
        symbols,_=bind(s,o,p,parts)
        peer,=[z for z in PEERS if z!=p]
        other,_=bind(s,o,peer,parts)
        alt=bytes.fromhex(encode(o,p,other)['body'])
        placed=bytes.fromhex(rec['body']['body'])
        check(mask(alt,o.relocations(5))==mask(placed,o.relocations(5)) and alt!=placed,'cross-group negative')
        alternatives[hex(p)]=dict(changed_symbols=[k for k in symbols if symbols[k]!=other[k]],
                                  dissent=diff(alt,placed))
    return dict(rejected=rows,indistinguishable_setter_swaps=ambiguous,other_group=alternatives)


def proposal(previous):
    windows=[]
    blob=(HERE/'placed.bin').read_bytes()
    for i,p in enumerate(PEERS):
        old=one_old(previous,p)
        src=dict(encoding='binary',path=str(PREFIX/'placed.bin'),offset=535*i,length=535,
                 body_sha256=sha(blob[535*i:535*(i+1)]))
        entry=dict(old,source=src,evidence=str(PREFIX/'comparison.json'),prior_candidate=old,
                   source_kind='Rust 1.95.0 revm-bytecode 41.0.0 one-CGU compiler object with PC-relative fields placed',
                   boundary_basis='Full compiler function, #115 FDE, CIE and exception program agree. '
                                  'Exterior adapters, tables, loader slots and diagnostic references determine '
                                  '16 operands under the local table grouping hypothesis tested on six copies.')
        del entry['relocations']
        windows.append(entry)
    names=['comparison.json','placed.bin','previous.json','forecast.json','routes.json','controls.json',
           'link.json','uses-opt.bin','multi.bin','uses.bin','compiler.bin']
    return dict(windows=windows,data_windows=[],evidence_sha256={str(PREFIX/k):sha((HERE/k).read_bytes())for k in names})


def main():
    ap=argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument('--save',action='store_true')
    ap.add_argument('--propose',type=Path)
    cli=ap.parse_args()
    for name,digest in [('forecast.json',FREEZE),('previous.json',OLD),('link.json',PROOF),
                        ('compiler.bin','5210189fec6d73776e226f07d53b235d4666dd859eff3e2b04c1ce25b028c233')]:
        check(sha((HERE/name).read_bytes())==digest,'pin '+name)
    plan=predict()
    orig,o,m=sources()
    s=hidden(0xcc,o)
    previous=json.loads((HERE/'previous.json').read_bytes())
    identical(canon(lineage(s,orig,o,m,plan,previous)),(HERE/'lineage.log').read_bytes())
    # Only now read intact peer and control functions, CFI and exception data.
    t=u.load_target()
    report,blob=reveal(t,plan,previous,orig,o,m)
    r=route(s,t,plan)
    r.update(corroboration=corroborate(s,t,plan),publication=publication(s,t,plan))
    negative=controls(s,t,plan,r,orig,o,m)
    for k,v in [('placed.bin',blob),('comparison.json',canon(report)),('routes.json',canon(r)),
                ('controls.json',canon(negative))]:
        path=HERE/k
        if cli.save:
            path.write_bytes(v)
        identical(path.read_bytes(),v)
    print('node #115',NODE)
    for row in report['records'].values():
        print(hex(row['start']),'prior/placed',row.get('prior_matches','control'),535-len(row['new_differences']),
              'fields',len(row['fields']),'LSDA',hex(row['frame']['lsda']),'of',len(row['frame']['trials']))
    survey=r['survey']
    print('PASS slot',hex(r['got']),'cell',hex(r['cell']),'uses/FDEs',survey['slot_uses'],survey['slot_users'],
          'direct calls/FDEs',len(survey['calls']),survey['caller_count'])
    print('PASS 1070 bytes, 1024 field bits, 648 metadata bytes challenged,',
          len(negative['rejected']),'exclusions or mutations rejected, 2 indistinguishable setter swaps')
    if cli.propose:
        with cli.propose.open('xb')as f:
            f.write(canon(proposal(previous)))


if __name__=='__main__':
    main()

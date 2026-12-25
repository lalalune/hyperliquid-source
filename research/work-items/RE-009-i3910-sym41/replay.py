"""Only after exhaustive alternatives freeze, decode actual words, FDEs and LSDA sites."""
from copy import deepcopy
from pathlib import Path
import sys
from outside import *
from capture import mask
from methods import frame_reader,project
from prove import main as freeze,save,attempt

TOOL_HASH='3a15a9ddb3065cd96e8b01392ad2c00b6390b2575d788ecac8a098e21c4d06ba'


def no_handler(sites,k):
    covering=[r for r in sites if r[0]<=k-1 and k+4<=r[0]+r[1]]
    check(len(covering)==1 and tuple(covering[0][2:])==(0,0),'local handler on visitor call')
    return list(covering[0])


def frame_rows(read,t,p,expected):
    f=t.frame(p)
    rows=read(p,f['fde'],f['range'])
    check(rows==expected,'different CFI')
    return dict(fde=f['fde'],cie=f['cie_va'],program=f['cfa'].hex(),rows=rows,
                lsda=f['lsda_va'],sites=f['sites'])


def reveal(plan,t,read):
    prior=inputs()
    typed=json.loads((HERE/'objects.json').read_bytes())['typed']
    out={}
    tests=[]
    for p,role in FAMILY.items():
        source=prior[p]['raw']
        actual=t.body(p,len(source))
        check(mask(actual,FIELDS[p])==source and t.frame(p)['range']==len(source),'earlier raw prediction')
        expected=typed['roles'][role]
        unwind=frame_rows(read,t,p,expected['caller_unwind'])
        by_call=[no_handler(unwind['sites'],k)for k in FIELDS[p]]
        changed=deepcopy(unwind['rows'])
        changed[0][2]+=8
        tests.append(attempt(role+' altered CFI',lambda:frame_rows(read,t,p,changed)))
        for k in FIELDS[p]:
            tests.append(attempt(role+' new landing '+str(k),lambda:no_handler([(k-1,5,8,0)],k)))
        calls=[]
        for k in FIELDS[p]:
            q=p+k+4+i32(actual,k)
            f=frame_rows(read,t,q,expected['unwind'])
            check(q in plan['candidates'][role] and f['lsda']is None,'actual candidate')
            check(f['rows']==plan['visitors'][hex(q)]['cfi'],'visitor record')
            calls.append(dict(field=k,pc=p+k-1,target=q,saved_at_reader=p+k+4,saved_in_constructor=q+100,
                              observed=actual[k:k+4].hex(),frame=f))
        out[role]=dict(p=p,n=len(source),compared=len(source)-8,source=sha(source),actual=sha(actual),
                       calls=calls,unwind=unwind,covering=by_call)
    return out,tests


def alternatives(plan,t):
    known=inputs()
    candidates=plan['candidates']
    all_rows=[]
    for code,r in sorted(plan['alternatives'].items()):
        changed={}
        for p,role in FAMILY.items():
            bundle=r['placements'][role]
            source=known[p]['raw']
            proposed=project(source,p,FIELDS[p],bundle['endpoints'])
            check(sha(proposed)==bundle['sha256'],'precommitted plan')
            observed=t.body(p,len(source))
            changed[role]=[[k,a,b]for k,(a,b)in enumerate(zip(proposed,observed))if a!=b]
            check(mask(proposed,FIELDS[p])==mask(observed,FIELDS[p]),'mask agreement')
            check(set(bundle['endpoints'])<=set(candidates[role]),'typed prediction')
        all_rows.append(dict(choices=code,order=r['order'],bijective=r['bijective'],
                             difference_count=sum(map(len,changed.values())),changes=changed))
    check(len(all_rows)==16 and sum(not r['difference_count']for r in all_rows)==1,
          'raw alternative count')
    return all_rows


def surrounds(plan,t):
    checked={}
    for key,protected in plan['ingress']['protected_offsets'].items():
        f=t.frame(int(key,16))
        pads=sorted({r[2]for r in f['sites']or []if r[2]})
        check(not set(pads)&set(protected),'EH entry bypasses flag or switch guard')
        checked[key]=pads
    root_checks={}
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    cover=set(sum(plan['candidates'].values(),[]))|set(FAMILY)
    for p,role in FAMILY.items():
        f=t.frame(p)
        skip=set(plan['paths'][role]['copied_ancestors'])
        k=FIELDS[p][1]
        tail=set(range(k-28,k))
        guard=1128 if p==BINARY else 1126
        pads=sorted({r[2]for r in f['sites']if r[2]})
        check(not set(pads)&(skip|tail|{guard}),'EH enters binary path')
        code=t.body(p,f['range'])
        uses={k:q for k,q in operands(md,code,p).items()if q in cover}
        check(sorted(uses)==list(FIELDS[p]),'hidden reader uses')
        root_checks[role]=dict(pads=pads,uses=uses)
    sh=plan['support']
    constructor=t.frame(sh['constructor'][0])
    alloc=t.frame(sh['format_inner'][0])
    check(constructor['lsda_va']is None and (269,94,376,0)in alloc['sites'],'inner cleanup')
    return dict(exterior_landing_pads=checked,readers=root_checks,constructor_fde=constructor['fde'],
                alloc_fde=alloc['fde'],alloc_sites=alloc['sites'],alloc_lsda=alloc['lsda_va'])


def run(record):
    plan=freeze()
    path=Path('tools/unwind_compare_115.py')
    check(sha(path.read_bytes())==TOOL_HASH,'static comparison library revision')
    sys.path.insert(0,str(path.parent.resolve()))
    import unwind_compare_115 as lib
    image=lib.load_target()
    with TARGET.open('rb')as handle:
        frame=ELFFile(handle).get_section_by_name('.eh_frame')
        read=frame_reader(frame.data(),frame['sh_addr'])
    roots,controls=reveal(plan,image,read)
    landings=surrounds(plan,image)
    choices=alternatives(plan,image)
    result=dict(readers=roots,landings=landings,comparisons=choices,unwind_controls=controls,
                masked_bytes=16,additional_raw_credit=0)
    save('comparison.json',result,record)
    for tag,r in roots.items():
        print(tag,'retained',r['compared'],'of',r['n'],'observed only',
              [(x['field'],hex(x['target']))for x in r['calls']])
    for trial in choices:
        print(trial['choices'],trial['order']or'alias',trial['difference_count'],'differing bytes')
    print('PASS',sum(map(len,landings['exterior_landing_pads'].values())),
          'distinct within-frame landing offsets, 6 rejected unwind mutations')
    print('No ordering selected. No additional raw coverage.')


if __name__=='__main__':
    check(sys.argv[1:]in ([],['--record']),'usage')
    run(bool(sys.argv[1:]))

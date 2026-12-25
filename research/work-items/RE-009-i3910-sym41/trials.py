"""Order and layout controls, with no reference to the four measured call fields."""
from collections import Counter
import json
from outside import HERE,FAMILY,BINARY,HEX,FIELDS,check,sha
from cohort import NARROW
from layout import fill


def archives():
    profiles=json.loads((HERE/'objects.json').read_bytes())
    check(sha((HERE/'objects.json').read_bytes())=='0cb15e96b61a66491e2ebf32229f10c0bcac5dc4a99a75d6d984c9f09adab5c6',
          'fresh compiler data')
    master=profiles['typed']
    for tag,r in profiles.items():
        check(r['units']==1 and r['names_sorted'],'visit_seq arm grouping')
        if tag in ('00','01','10','11'):
            check(not r['original_order'] and r['order']==tag,'controlled LLD link')
        else:
            check(r['original_order'],'ordinary order')
        for p,role in FAMILY.items():
            a=r['roles'][role]
            ref=master['roles'][role]
            delta=int(tag=='control')
            check(ref['length']==a['length']+delta and list(FIELDS[p])==[k+delta for k in a['edge_offsets']],
                  'reader size and offsets')
            check((ref['parent_code']==a['parent_code'])==bool(not delta),'parent opcodes')
            check(ref['code']==a['code'] and ref['unwind']==a['unwind'],'child and CFI')
            if tag=='control':
                k='169'if p==BINARY else '167'
                check('any_num'in a['parent_source']['fields'][k][2] and a['parent_source']['fields'][k][0]==4,
                      'single crate PLT32')
                check('any_num'in ref['parent_source']['fields'][str(int(k)+1)][2] and
                      ref['parent_source']['fields'][str(int(k)+1)][0]==9,'split GOTPCREL')
    return profiles


def cases():
    out={}
    for file in ('baseline.log','sweep.log','extend.log'):
        for line in (HERE/file).read_text().splitlines():
            name,bits,labels,*rows=line.split()
            suffixes=labels.split(',')
            check(len(rows)==6 and len(set(suffixes))==12 and suffixes==sorted(suffixes),'same CGU order')
            record={}
            for row in rows:
                vals=row.split(',')
                n,k0,k1,x,y,q,r=map(int,vals[:7])
                check(x!=y and (x>y)==(q>r),'ELF order')
                record[n]=dict(first=x,second=y,pair=[q,r],fields=[k0,k1],body=vals[7],child=vals[8])
            check(sorted(record)==[*NARROW,2066,2236],'dimensions')
            check(bits==''.join(str(int(r['first']>r['second']))for r in record.values()),'order signs')
            check(sorted(k for r in record.values()for k in (r['first'],r['second']))==list(range(12)),'one role per slot')
            check(name not in out,'unique trial')
            out[name]=(bits,record)
    check(list(out)==['default',*map(str,range(128))],'control range')
    return out


def order_test(samples,ranks,profiles):
    natural=Counter()
    visible={}
    below={}
    complete={}
    template=ranks['slots']
    public=[k for k in template if k[0]!='k']
    for name,(bits,records)in samples.items():
        natural[bits[-2:]]+=1
        stage=[None]*12
        for n,r in records.items():
            if n in NARROW:
                label,a,b=NARROW[n]
            else:
                tag='bytes'if n==2066 else 'hex'
                label='b256'if n==2066 else 'h256'
                root=profiles['typed']['roles'][tag]
                a,b=root['edge_offsets']
                check(r['body']==root['parent_code']and r['child']==root['code'],'common U256 root')
            check(r['fields']==[a,b]and r['body']==samples['default'][1][n]['body']and
                  r['child']==samples['default'][1][n]['child'],'all fields')
            stage[r['first']]=label+'a'
            stage[r['second']]=label+'c'
        if bits[:4]==ranks['visible_order']:
            visible[name]=bits[-2:]
        if [k for k in stage if '256' not in k]==[k for k in public if '256' not in k]:
            below[name]=bits[-2:]
        if [k[:-1]+'?' if '256' in k else k for k in stage]==public:
            complete[name]=bits[-2:]
        tag='legacy'+(''if name=='default'else name)
        if tag in profiles:
            obj=profiles[tag]
            check(bits[-2:]==obj['order'],'verified profile')
            for n,a,b,x,y,u,v in obj['families']:
                row=records[n]
                check([x,y]==row['pair']and [a,b]==row['fields']and (x>y)==(u>v),'archived ordinary link')
    check(len(natural)==4 and len(set(visible.values()))>1,'order variation under four visible signs')
    return dict(counts=dict(natural),n=len(samples),same_four_signs=visible,
                same_order_of_eight=below,same_structure_of_twelve=complete)


def layout_test(archive,run,profiles):
    expected=run['slots']
    check(expected==json.loads((HERE/'labels.json').read_bytes()),'exterior order')
    for tag,rows in archive['controls'].items():
        check(len(rows)==20 and {r[1]for r in rows}==({105}if tag=='retained'else{98}),'inline control')
    baseline=archive['links']['00']
    report={}
    for tag,trial in archive['links'].items():
        labels=fill(tag,expected)
        check(labels==[r['label']for r in trial['methods']],'full 22 labels')
        roots=trial['readers']
        positions={}
        first=trial['methods'][0]['p']
        for q,r,t,base in zip(labels,trial['methods'],run['methods'],baseline['methods'],strict=True):
            check(r['p']-first==t['address']-run['methods'][0]['address'] and r['n']==t['size'],
                  'exterior slot and extent')
            check(r['unlinked']==t['masked'],'same method outside relocation fields')
            check(r['p']==base['p'] and r['raw']==base['raw'] and r['refs']==base['refs'] and
                  r['cfi']==base['cfi'],'unchanged linked methods')
            positions[q]=r['p']
        changed=[]
        for length,r in roots.items():
            fixed=baseline['readers'][length]
            check(fixed['p']==r['p'] and fixed['unlinked']==r['unlinked'],'reader layout')
            for k,q,label in r['edges']:
                check(positions[label]==q,'linked call edge')
            if length in ('2066','2236'):
                bit=tag[0 if length=='2066'else 1]
                check((r['raw']!=fixed['raw'])==(bit=='1'),'isolated call bytes')
                ref=profiles['typed']['roles']['bytes'if length=='2066'else'hex']
                check(r['unlinked']==ref['parent_code'],'captured parent')
                if bit=='1':
                    changed.append(int(length))
            else:
                check(r==fixed,'narrow preservation')
        report[tag]=dict(changed_from_00=sorted(changed),same_full_methods=22,
                         identical_narrow_callers=4,projected_offsets=[r['p']-first for r in trial['methods']])
    check(sorted(report)==['00','01','10','11'],'every order')
    return report

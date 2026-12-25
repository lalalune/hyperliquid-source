"""Cross-check the recorded probe and disjoint-node ledgers. No node calls used."""
from collections import Counter
from copy import deepcopy
import hashlib
import itertools
import json
from pathlib import Path
import sys

from experiment import FAMILIES, source

HERE=Path(__file__).resolve().parent
NODE='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PERMS={''.join(v) for v in itertools.permutations('sac')}


def check(test,reason):
    if not test:
        raise ValueError(reason)


def proof(node, links):
    check(node['target']==NODE,'digest')
    check(node['unavailable']==[['0x3d4a1f0','0x3d4c310'],['0x125b3c8','0x125b644']],'erasure')
    check(not node['relocation_addends'] and not node['dynamic_symbols'],'additional pointer')
    check(not any(x['anchored_references'] for x in node['data'].values()),'anchored pointer')
    check(not any(x['unbounded']['references'] for x in node['data'].values()),'unbounded pointer')
    check(node['table_control']['unbounded_control_positives']==5,'missing table control')
    check(sum(sum(x['unbounded']['pairs'].values()) for x in node['data'].values())==113855,
          'changed candidate-table count')
    check(set(node['controls'])=={row[-1] for row in node['code']['.text']['external']},'external edge')
    stable=links['exterior']
    for tag,target in [('scan','scan'),('decode','decode'),('extend','extend'),('encoder','encode')]:
        check(stable[tag]==node['orders'][target],'disagreeing family '+tag)
    base=links['baseline']
    slots=sorted(int(base['details'][k+'_fold']['va'],16) for k in FAMILIES)
    check(len(set(slots))==3 and [x-slots[0] for x in slots]==[0,640,1280],'slots')
    fields=set(links['relocation_fields'])
    check(len(fields)==9 and len(links['variants'])==12,'physical fields')
    outside={s['at']:s for s in base['sites'] if s['hidden'] and s['child'].endswith('_fold')}
    check(len(outside)==6,'full and tail multiplicity')
    assignments={}
    table=Counter()
    digest_sets={}
    for variant,v in links['variants'].items():
        check(v['source_sha256']==hashlib.sha256(source(variant).encode()).hexdigest(),'source derivation')
        order=v['fold']
        check(order in PERMS and set(v['folds'])==set(FAMILIES),'local bijection')
        check({row[0] for row in v['calls']}==fields and len(v['calls'])==9,'input fields')
        check(not set(v['differences_from_first'])-{'.note.gnu.build-id','.text','.strtab','.symtab'},
              'unexplained section')
        role={int(rec['va'],16):k for k,rec in v['folds'].items()}
        check(sorted(role)==slots and ''.join(role[x][0] for x in slots)==order,'fold order')
        observed={}
        for at,raw,dest in v['calls']:
            p=int(at,16)
            to=int(dest,16)
            check(len(raw)==8 and p+4+int.from_bytes(bytes.fromhex(raw),'little',signed=True)==to,
                  'relative call operand')
            if at in outside:
                check(role[to]==outside[at]['parent'],'typed scanner')
            else:
                k=role[p-0x97]
                check(to==int(base['details'][k+'_extend']['va'],16),'typed dispatcher')
            observed[p]=raw
        table[order]+=1
        assignments[variant]=observed
        digest_sets.setdefault(order,set()).add(v['text_sha256'])
    check(set(table)==PERMS and all(len(v)==1 for v in digest_sets.values()) and
          len(set.union(*digest_sets.values()))==6,'six text classes')
    changed={at:len({data[at] for data in assignments.values()}) for at in next(iter(assignments.values()))}
    check(set(changed.values())=={3},'missing operand alternative')
    return table


def negative_controls(node,links):
    bad=[]
    key=next(iter(links['variants']))
    for defect in ['digest','erasure','dynamic','table','deep','family','operand','slot','source','unwind']:
        a,b=deepcopy(node),deepcopy(links)
        v=b['variants'][key]
        if defect=='digest':
            a['target']='0'*64
        elif defect=='erasure':
            a['unavailable'][0][1]='0x3d4c300'
        elif defect=='dynamic':
            a['relocation_addends'].append(['0x0',8,'0x3d4bb91'])
        elif defect=='table':
            a['data']['.rodata']['anchored_references'].append({'result':'0x3d4be10'})
        elif defect=='deep':
            a['data']['.rodata']['unbounded']['references'].append({'result':'0x3d4be10'})
        elif defect=='family':
            b['exterior']['extend']='sac'
        elif defect=='operand':
            v['calls'][0][1]='00000000'
        elif defect=='slot':
            v['fold']=v['fold'][::-1]
        elif defect=='source':
            v['source_sha256']='0'*64
        elif defect=='unwind':
            v['differences_from_first']['.eh_frame']=1
        try:
            proof(a,b)
        except ValueError:
            bad.append(defect)
        else:
            raise ValueError('negative control accepted '+defect)
    return bad


if __name__=='__main__':
    node=json.loads((HERE/'outside.json').read_text())
    links=json.loads((Path(sys.argv[1]) if len(sys.argv)>1 else HERE/'links.json').read_text())
    counts=proof(node,links)
    print('Linux x86-64 node #115',NODE)
    print('Rejected 113855 possible table references. Found all 5 known jump-table entries.')
    print('Node exterior',node['orders'])
    print('Compiler exterior',links['exterior'])
    print('Linked probe counts',sorted(counts.items()))
    print('PT_LOAD bytes',links['load_bytes'],'before masking nine rel32 fields and 20 build-ID bytes')
    print('Same projected SHA-256',links['masked_load_sha256'])
    print('Negative controls rejected',', '.join(negative_controls(node,links)))
    print('Six role orders remain feasible in the probe. No independent #115 assignment.')

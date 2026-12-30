#!/usr/bin/env python3
"""Run the five-window conditional comparison and challenge its assumptions."""
from copy import deepcopy
from itertools import permutations
import json
from pathlib import Path
import sys

from predict import image,predict,HERE,GROUP,FOLDS,CALLERS,check,one,sha
from capture import verify,refs,mask


def refuses(fn):
    try:
        fn()
    except (ValueError,SystemExit,AssertionError):
        return
    raise ValueError('control accepted')


def independent(folder):
    image.GROUP = GROUP
    view = image.Outside()
    data = json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
    text,code = predict(view,data)
    check(text==(folder/'prediction.json').read_bytes() and code==(folder/'predicted.bin').read_bytes(),
          'frozen record')
    plan = json.loads(text)
    print('predicted with five complete text and FDE extents hidden',len(code),sha(code))
    for a,b in view.hidden:
        section = '.text' if a in GROUP else '.eh_frame'
        for pc in [a,b-1]:
            refuses(lambda: view.at(pc,1,section))
            check(view.parts[section][pc-view.base[section]]==204,'erasure')
    witnesses = [0x3c27ce8,0x3c27ee9,0x3d48970+28,0x3d48700+23,0x3d48970+73,0x3d4a1f0+0x3c7]
    for scanner in plan['scans'].values():
        witnesses.extend(int(scanner['start'],16)+off for off in scanner['calls'])
    for va in witnesses:
        pos = va-view.base['.text']
        view.parts['.text'][pos] ^= 1
        refuses(lambda: predict(view,data))
        view.parts['.text'][pos] ^= 1
    check(len(plan['without_scans'])==6,'assignment alternatives')
    print('refused',2*len(view.hidden),'erased endpoint reads and',len(witnesses),'external mutations')
    return plan,code


def control(target,row):
    count = 0
    for index,field in enumerate(row['fields']):
        for fault in ('destination','classification','definition','remove'):
            test = deepcopy(row)
            bad = test['fields'][index]
            if fault=='destination':
                bad['to']='wrong'
            elif fault=='classification':
                bad['class']='other'
            elif fault=='remove':
                test['fields'].pop(index)
            elif field['class']=='symbol':
                bad['compiled']={'undefined':'wrong'}
            else:
                bad['compiled']['sha256']='0'*64
            refuses(lambda:verify.check(target,test))
            count += 1
    test = deepcopy(row)
    test['sha256'] = '0'*64
    refuses(lambda:verify.check(target,test))
    test = deepcopy(row)
    next(f for f in test['fields'] if f['kind']==4)['delta'] += 1
    refuses(lambda:verify.check(target,test))
    return count+2


def check_role(link,plan):
    item = one(r for r in plan['rows'] if r['start']==link['start'])
    check(link['role']==item['role'],'role')
    lane = link['role'].removesuffix('_fold')
    scan = plan['scans'][lane]
    check(scan['role']==link['start'] and scan['calls']==link['caller']['calls'],'typed calls')
    child = one(link['children'])
    check(child['offset']==151 and child['width']=={'account':96,'contract':40,'slot':88}[lane],
          'linked row stride')
    check(image.at_target(bytes.fromhex(child['extend']),int(child['linked'],16),172)==int(child['bridge'],16),
          'linked bridge')


def audit(folder):
    plan,placed = independent(folder)
    target = refs.Target()
    records = json.loads((folder/'records.json').read_text(encoding="utf-8"))
    links = json.loads((folder/'links.json').read_text(encoding="utf-8"))
    matrix = json.loads((folder/'matrix.json').read_text(encoding="utf-8"))
    check([int(r['start'],16) for r in records]==list(GROUP),'scope')
    actual = bytearray()
    rejected = raw_equal = unmasked = 0
    for row,link,item in zip(records,links,plan['rows'],strict=True):
        verify.check(target,row)
        check(link['start']==item['start']==row['start'] and link['symbol']==row['symbol'],'root')
        check(link['object_unwind']==link['linked_unwind']=='equal','unwind')
        va = int(row['start'],16)
        if va in FOLDS:
            check_role(link,plan)
            bad = deepcopy(link)
            bad['children'][0]['width'] += 8
            refuses(lambda:check_role(bad,plan))
        raw = bytes.fromhex(link['raw'])
        body = target.elf.body(va,row['bytes'])
        actual.extend(body)
        check(sha(body)==item['placed_sha256'] and sha(raw)==row['sha256']==item['object_sha256'],
              'prediction hashes')
        fields = row['fields']
        check(mask(bytes.fromhex(link['code']),[f['offset']for f in fields])==raw,'linked caller bytes')
        for f,source in zip(fields,item['fields'],strict=True):
            check(f['class'] in refs.SAME and f['delta']==0 and
                  all(f[k]==source[k] for k in ('offset','kind','to')), 'prediction field')
            place = image.at_target(body,va,f['offset'])
            check(place==int(source['destination'],16),'prediction displacement')
            if f['class']=='code':
                child = one(c for c in link['children'] if c['offset']==f['offset'])
                check(child['size']==f['compiled']['size'] and child['role']==f['compiled']['function'],
                      'linked child')
                operand = image.at_target(bytes.fromhex(link['code']),int(link['linked'],16),f['offset'])
                check(operand==int(child['slot_or_entry'],16) and
                      (operand!=int(child['linked'],16))==(f['kind']==9),'local call')
        rejected += control(target,row)
        n = len(raw)-4*len(fields)
        raw_hits = sum(x==y for x,y in zip(raw,body,strict=True))
        raw_equal += raw_hits
        unmasked += n
        print(row['start'],link['role'],'raw',raw_hits,'/',len(raw),'unmasked',n,'/',n,'placed',len(body),
              'fields',len(fields),'object and linked unwind equal')
    check(bytes(actual)==placed,'five roots')
    expected = [dict(linked=link['linked'],role=link['role'],target=hex(va),direct_comparator=True,
                     incoming=hex(va)==link['start']) for link in links[:3] for va in FOLDS]
    check(matrix==expected and len(matrix)==9 and len({k['linked']for k in links[:3]})==3,
          'comparison matrix')
    positions = {v['role']:k for k,v in plan['scans'].items()}
    allowed = []
    for order in permutations(CALLERS):
        if all(positions[hex(va)]==lane for va,lane in zip(FOLDS,order,strict=True)):
            allowed.append(order)
    check(len(allowed)==1 and sum(r['incoming'] for r in matrix)==3,'conditional assignment')
    print('nine equal fold comparisons, six bijections, one with incoming scanner edges visible')
    print('PASS',verify.summary(records))
    print('raw',raw_equal,'unmasked',unmasked,'placed',len(placed),
          'refused',rejected,'record mutations and three incorrect linked strides')


if __name__=='__main__':
    audit(Path(sys.argv[1]).resolve() if sys.argv[1:] else HERE)

#!/usr/bin/env python3
"""Replay the concealed-body prediction and run the upstream reference checks unchanged."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

from predict import image, HERE, START, WIDTH, predict, check, one, sha
from capture import masked, refs, verify


def refused(action):
    try:
        action()
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError('corruption accepted')


def before_comparison(folder):
    image.GROUP = tuple(START.values())
    view = image.Outside()
    data = json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
    frozen,blob = predict(view,data)
    check(frozen==(folder/'prediction.json').read_bytes() and blob==(folder/'predicted.bin').read_bytes(),
          'independent replay changed')
    plan = json.loads(frozen)
    print('prediction',sha(blob),'bytes',len(blob))
    for a,b in view.hidden:
        section = '.text' if a in image.GROUP else '.eh_frame'
        for va in (a,b-1):
            refused(lambda: view.at(va,1,section))
            i = va-view.base[section]
            check(view.parts[section][i]==0xcc,'masked endpoint')
    # Alter only disjoint input evidence. Each independent prediction must fail.
    sites = [0x3c282bf,0x3c27fdf,0x3c2859f,0x3c27a20+344,0x3d4a1f0+0x2c2,
             0x3d48700+23,0x3d48830+68,int(data['native']['arc_release']['start'],16)]
    sites.extend(int(path[0],16)+151 for path in plan['fold_chains'].values())
    for site in sites:
        pos = site - view.base['.text']
        view.parts['.text'][pos] ^= 1
        refused(lambda: predict(view,data))
        view.parts['.text'][pos] ^= 1
    for lane,slot in plan['growth'].items():
        address = int(slot,16)
        pointer = view.dyn.pop(address)
        refused(lambda: predict(view,data))
        view.dyn[address] = pointer
    print('refused',2*len(view.hidden),'masked endpoint reads,',len(sites),
          'disjoint witness mutations and',len(plan['growth']),'missing GOT entries')
    return plan,blob


def changes(target, before, after, link, prediction):
    verify.check(target,before)
    verify.check(target,after)
    for key in ('bytes','start','sha256'):
        check(before[key]==after[key],'root changed')
    check(after['start']==link['start']==prediction['start'] and after['symbol']==link['symbol'],
          'inconsistent root')
    raw = bytes.fromhex(link['raw'])
    linked = bytes.fromhex(link['linked_hex'])
    buf = bytearray(raw)
    offsets = [f['offset'] for f in after['fields']]
    check(sha(raw)==after['sha256']==prediction['object_sha256'] and masked(linked,offsets)==raw,
          'compiler input changed')
    base,here = int(after['start'],16),int(link['linked'],16)
    actual = target.elf.body(base,len(buf))
    count = children = rejected = 0
    for old,f,expected in zip(before['fields'],after['fields'],prediction['fields'],strict=True):
        check(all(old[k]==f[k]==expected[k] for k in ('offset','kind','to')) and
              old['delta']==f['delta']==0, 'field shape')
        check(f['class'] in refs.SAME,'unresolved field')
        if old['class'] not in refs.SAME:
            check(old['class']=='other' and f['class']=='code', 'unexpected class transition')
            count += 1
        else:
            check(f['class']==old['class'],'reference regression')
        off = f['offset']
        struct.pack_into('<i',buf,off,int(expected['slot_or_entry'],16)-base-off-4)
        if f['class']=='code':
            child = one(c for c in link['children'] if c['offset']==off)
            check(child['name']==f['compiled']['function'] and child['size']==f['compiled']['size'] and
                  here+off+4+struct.unpack_from('<i',linked,off)[0]==int(child['cell_or_entry'],16),
                  'linked child')
            children += 1
        # Every offset, including the previously matching fields, is challenged.
        for damage in ('to','class','compiled'):
            record = deepcopy(after)
            bad = one(item for item in record['fields'] if item['offset']==off)
            if damage=='to':
                bad['to']='wrong'
            elif damage=='class':
                bad['class']='other'
            elif f['class']=='code':
                bad['compiled']['sha256']='0'*64
            elif f['class']=='location':
                bad['compiled']['location'][1] += 1
            else:
                bad['compiled']={'undefined':'wrong'}
            refused(lambda: verify.check(target,record))
            rejected += 1
    check(children==len(link['children']), 'extra child')
    if prediction['lane']!='delete':
        ext,bridge = link['subcalls']
        check(ext['same'] and ext['size']==769 and not bridge['same'] and bridge['want']==790,
              'driver comparison')
        code = bytes.fromhex(bridge['body'])
        ops = {i.address:i for i in image.instructions(code,0)}
        candidates = [width for width in set(WIDTH.values())
                      if [(ops[i].mnemonic,ops[i].op_str) for i in bridge['updates']]==
                      [('add',f'r15, {width:#x}'),('add',f'rbx, -{width:#x}')]]
        check(len(code)==bridge['size'] and one(candidates)==bridge['stride']==WIDTH[prediction['lane']],
              'linked driver stride')
    for mutation in ('drop','digest','delta'):
        bad = deepcopy(after)
        if mutation=='drop':
            bad['fields'].pop()
        elif mutation=='digest':
            bad['sha256']='0'*64
        else:
            next(f for f in bad['fields'] if f['kind']==4)['delta'] += 1
        refused(lambda: verify.check(target,bad))
        rejected += 1
    check(buf==actual and sha(buf)==prediction['sha256'], 'placed root')
    matches = sum(x==y for x,y in zip(raw,actual))
    n = len(buf)-4*len(offsets)
    print(after['start'],'object',matches,'/',len(buf),'unmasked',n,'/',n,'placed',len(buf),
          'new code fields',count,'object and linked unwind',link['object_unwind'],link['linked_unwind'])
    return bytes(buf), rejected, count


def audit(folder):
    plan,blob = before_comparison(folder)
    target = refs.Target()
    before = json.loads((HERE/'baseline.json').read_text(encoding="utf-8"))
    after = json.loads((folder/'records.json').read_text(encoding="utf-8"))
    links = json.loads((folder/'links.json').read_text(encoding="utf-8"))
    false = json.loads((folder/'rejected.json').read_text(encoding="utf-8"))
    check(len(after)==len(set(a['start'] for a in after))==4,'incomplete scope')
    print('before',verify.summary(before))
    print('after',verify.summary(after))
    result = bytearray()
    refused_count = fixed = 0
    for a,b,l,p in zip(before,after,links,plan['rows'],strict=True):
        body,broken,new = changes(target,a,b,l,p)
        result.extend(body)
        refused_count += broken
        fixed += new
    check(bytes(result)==blob and fixed==15,'missing placements')
    verify.check(target,false)
    check(false['sha256']==after[-1]['sha256'] and 'erase_account' in false['symbol'] and
          [f['offset'] for f in false['fields'] if f['class'] not in refs.SAME]==[37],
          'same-length control')
    false['fields'][1]['class']='code'
    refused(lambda:verify.check(target,false))
    print('PASS',fixed,'gains, no losses,',refused_count,'record mutations and false account-key identity refused')


if __name__=='__main__':
    audit(Path(sys.argv[1]).resolve() if sys.argv[1:] else HERE)

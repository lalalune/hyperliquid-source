#!/usr/bin/env python3
"""Join the #115 step2-b user-map and slab paths to the spot ledger interpreter."""
import argparse
import importlib.util
import json
import struct
from collections import Counter
from pathlib import Path

import compare as c
from ledger import Counts, Ledger
from replay import Case, REGS, check, digest

HARNESS = c.HERE.parent/'RE-006-node115-i3915-step2-b'/'paths.py'
PIN = '14310595aba7ac80e2672ad63a6b5dd70e49dd91ea3d280365950a9b350a449f'


def harness(path):
    check(__debug__, 'step2-b fixture assertions must be enabled')
    check(digest(path.read_bytes()) == PIN, 'step2-b paths.py digest')
    spec = importlib.util.spec_from_file_location('step2_paths',path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Only a synthetic fixture constant changes. Pair #1 exists in the
    # four-entry ledger fixture, unlike the original step2-b asset 10123.
    check(module.ASSET == 10123, 'original synthetic asset')
    module.ASSET = 1
    return module


def joined(p, image, name, base, body):
    class Combined(p.Replay):
        def boundary(self, key, observe=False):
            regs = tuple(self.regs[k] for k in REGS)
            super().boundary(key,observe)
            if key.startswith('count_'):
                check(self.counted is None and regs[3] == self.case_data.kind, 'counter kind or duplicate')
                self.counted = self.counts.apply(self.case_data, regs[0],regs[3],p.USER)
            if key == 'release':
                check(self.hold is None and regs[1] == p.U, 'release user pointer or duplicate')
                self.hold = self.ledger.apply(self.case_data,regs,p.USER)
                check(self.hold[0] in ('debit','overflow'), 'unexpected metadata fault')

        def run_case(self, params, case_data, probe=None):
            self.case_data = case_data
            self.counted = self.hold = None
            result = self.fixture(*params,probe=probe)
            return {**result,'counts':self.counted,'hold':self.hold}

    engine = Combined(image,name,body)
    engine.base = base
    engine.step_limit = 12000
    engine.counts = Counts(image,0xb70 if name == 'large' else 0)
    engine.ledger = Ledger(image)
    return engine


def fixtures():
    for shape in ('long','short','flat','tree','miss','tree_empty','tree_miss','survivor'):
        for side in (0,1):
            for active in (False,True):
                for kind, linked, capacity, price, count, second, scale, hold in [
                    (10,2,1,375,3,'tree',3,50000),
                    (10,0,2,375,1,'ring',0,17),
                    (266,None,4,375,2,'vacant',1,0),
                    (10,1,4,(1<<63)-1,0,'vacant',19,50),
                ]:
                    args = (shape,linked,side,price,active,kind,14,capacity)
                    data = Case(kind=kind,volume=count,secondary=second,decimals=scale,hold=hold)
                    yield args,data


def check_case(p, args, data, r, name):
    shape,n,side,price,active,kind,reason,capacity = args
    waiting = shape in ('long','short')
    quantity = 0 if waiting else 37
    length = 2 if waiting else 3
    check(r['returned'] == 1 and r['length'] == length, 'publication')
    check(r['total'] == (50 if waiting else 13), 'aggregate change')
    check(r['slab'] == ([2,2,0] if waiting else [1,1,2]), 'slot return')
    live = 1 + int(waiting and active)
    check(r['user'] == [int(not waiting),0,live,live], 'user deque and set')
    if not waiting:
        check(r['diff'] == (struct.pack('<QQQ',price,p.ASSET,p.ID)+p.USER+bytes([side])).hex(),
              'unlink diff')
    trace = r['trace']
    check([v for v in trace if v[0] == 'release'] == [['release',length,side,price,quantity]],
          'post-unlink release')
    check([v for v in trace if v[0].startswith('count_')] ==
          ([['count_'+name,length,kind]] if waiting or active else []), 'counter gate')
    check((r['counts'] is not None) == (waiting or active), 'counter transition')
    check([v for v in trace if v[0]=='grow'] == ([['grow',capacity]] if capacity<length else []),
          'growth point')
    if r['counts'] is not None:
        check(r['counts'][0] == max(data.volume-1,0),'counter amount')
    if quantity and price == (1<<63)-1:
        check(r['hold'] == ['overflow'], 'product overflow')
    else:
        due = quantity * (10**data.decimals if side else price)
        check(r['hold'] == ['debit',2 if side else 3,due,data.hold,max(0,data.hold-due),due>data.hold],
              'hold mutation')


def effects(target, source):
    # Vary one synthetic field at the helper return. The level, aggregate,
    # slot and published removal diff reflect the original removal of 37.
    controls = []
    for side in (0,1):
        args = ('flat',2,side,375,True,10,14,1)
        data = Case(volume=3,secondary='tree',decimals=3,hold=50000)
        for off,width,value in ((0xe0,8,41),(0xe8,8,41),(0x68,8,266),(0xd2,1,side^1),(0xb0,8,380)):
            probe = (off,width,value)
            result = target.run_case(args,data,probe)
            check(result == source.run_case(args,data,probe),('control difference',args,probe))
            new_side = value if off == 0xd2 else side
            price = value if off == 0xb0 else 375
            quantity = value if off == 0xe0 else 37
            due = (1000 if new_side else price)*quantity
            expected = ['debit',2 if new_side else 3,due,50000,50000-due,False]
            check(result['hold']==expected and result['counts']==[2,2,2,False], 'changed hold or counter')
            check(result['total']==13 and result['slab']==[1,1,2], 'actual unlink is unchanged')
            check(result['diff'][:16]==struct.pack('<Q',375).hex() and
                  result['diff'][-2:]==bytes([side]).hex(), 'original diff price and direction')
            controls.append(dict(side=side,field=hex(off),width=width,value=value,
                                 hold=result['hold'],counts=result['counts'],diff=result['diff']))
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--harness', type=Path, default=HARNESS)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    p = harness(args.harness)
    image = c.x.load_image(expected=c.SHA)
    records = json.loads((c.HERE/'records.json').read_bytes())
    rust = (c.HERE/'synthetic.bin').read_bytes()
    check(records['target_sha256']==c.SHA, 'record target')
    print('RE-006 #3915 #115',c.SHA)
    print('step2-b paths.py', PIN, 'synthetic asset', p.ASSET)
    print('synthetic.bin',digest(rust))
    rows = []
    at = 0
    for index,name in enumerate(('small','large')):
        current = records['rust'][index]
        body = rust[at:at+current['size']]
        at += len(body)
        check(digest(body) == current['sha256'], 'synthetic object')
        base = c.TWIN[index]
        check(base == p.STARTS[name], 'foreign FDE')
        _,end = image.exact_fde(base)
        captured = c.read(image,base,end-base)
        check(digest(captured) == records['target'][index]['sha256'],'target body')
        target = joined(p,image,name,base,captured)
        source = joined(p,image,name,int(current['synthetic_base'],16),body)
        summary = Counter()
        for number,(inputs,data) in enumerate(fixtures()):
            a = target.run_case(inputs,data)
            b = source.run_case(inputs,data)
            check(a == b,('joined target vs Rust',number,inputs,a,b))
            check_case(p,inputs,data,a,name)
            summary['cases'] += 1
            summary['counters'] += int(a['counts'] is not None)
            summary['secondary_removals'] += int(bool(a['counts'] and a['counts'][-1]))
            summary[a['hold'][0]] += 1
            summary['shortfalls'] += int(a['hold'][-1] is True)
            summary['waiting'] += int('diff' not in a)
            summary['resting_without_counter'] += int(a['counts'] is None)
            fields = {k:v for k,v in a.items() if k not in ('trace','event')}
            fields['event_sha256'] = digest(json.dumps(a['event'],sort_keys=True).encode())
            if not index:
                rows.append(dict(inputs=inputs,volume=data.volume,secondary=data.secondary,
                                 scale=data.decimals,hold=data.hold,result=fields))
            check(rows[number]['result'] == fields,('layout state difference',inputs))
            rows[number][name+'_trace'] = a['trace']
        expected = dict(cases=128,counters=80,debit=104,overflow=24,resting_without_counter=48,
                        secondary_removals=20,shortfalls=48,waiting=32)
        check(summary==expected and len(rows)==128 and len(set(fixtures()))==128, 'fixture counts')
        changed = effects(target,source)
        if not index:
            controls = changed
        check(controls==changed and len(controls)==10, 'controls by layout')
        print(name,json.dumps(summary,sort_keys=True),'changed-field checks',len(changed))
    check(at == len(rust), 'object length')
    output = (json.dumps(dict(cases=rows,controls=controls),separators=(',',':'), sort_keys=True)+'\n').encode()
    path = c.HERE/'joined.json'
    if args.write:
        path.write_bytes(output)
    check(path.read_bytes()==output,'joined result changed')
    print(path.name,len(output),digest(output))
    print('PASS common user/set, slab, publication, count and hold observations in both layouts')


if __name__ == '__main__':
    main()

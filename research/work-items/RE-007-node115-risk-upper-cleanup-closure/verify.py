#!/usr/bin/env python3
"""Static #3916 closure evidence only; never executes the captured node."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location('risk_inventory', HERE.parent / 'RE-007-node115-risk-function-inventory/verify.py')
INV = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INV)


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def verify(t, rows):
    for r in rows:
        start, end = int(r['start'], 16), int(r['end'], 16)
        INV.check(start >= 0x3800000 and t.fdes.get(start) == end, 'FDE bounds')
        code = t.read(start, end-start)
        INV.check(hashlib.sha256(code).hexdigest() == r['sha256'], 'body digest')
        ins = {a: (m, o) for a, n, m, o in t.md.disasm_lite(code, start)}
        for p in r['instructions']:
            INV.check(ins.get(int(p['site'], 16)) == (p['mnemonic'], p['operands']), 'instruction semantics')
        for c in r['incoming']:
            caller, site = int(c['caller'], 16), int(c['site'], 16)
            INV.check(t.fdes[caller] == int(c['caller_end'],16), 'caller bounds')
            t.operand(caller, site, start)
            INV.check(next(t.md.disasm_lite(t.read(site, 5), site))[2:] == ('call', hex(start)), 'incoming call')
        for c in r['outgoing']:
            site, dst = int(c['site'],16), int(c['destination'],16)
            INV.check(dst in t.fdes, 'callee FDE')
            if 'got' in c:
                got = int(c['got'],16)
                INV.check(t.rel.get(got) == dst, 'GOT destination')
                t.operand(start,site,got)
            else:
                t.operand(start,site,dst)
        outgoing_sites = {int(c['site'],16) for c in r['outgoing']}
        actual = {a for a,(m,o) in ins.items() if m == 'call' or (m == 'jmp' and not (o.startswith('0x') and start <= int(o,16) < end))}
        INV.check(actual == outgoing_sites, 'outgoing closure')


def main():
    t = INV.Target()
    rows = json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)['functions']
    verify(t, rows)
    for r in INV.load():
        if r['start_va'] in ('0x446c200', '0x3c0c8b0'):
            t.evidence(int(r['start_va'],16), r['status'], int(r['site'],16), int(r['ref'],16), int(r['text_va'],16), r['evidence'])
    callers = INV.reach(t,[int(r['start'],16) for r in rows])
    for r in rows:
        INV.check(callers[int(r['start'],16)] == {int(c['caller'],16) for c in r['incoming']}, 'whole-text caller scan')
    changes = [
        ('end', lambda r: r[0].update(end='0x3da3c0d')),
        ('body', lambda r: r[0].update(sha256='0'*64)),
        ('callee', lambda r: r[0]['outgoing'][0].update(destination='0x3d96a21')),
        ('different valid callee', lambda r: r[0]['outgoing'][0].update(destination='0x3cf0a00')),
        ('GOT binding', lambda r: r[1]['outgoing'][0].update(destination='0x3da3bd0')),
        ('caller site', lambda r: r[0]['incoming'][0].update(site='0x44713b1')),
        ('stride', lambda r: next(i for i in r[0]['instructions'] if i['site']=='0x3da3bf8').update(operands='rbx, 0x280')),
        ('omitted edge', lambda r: r[1]['outgoing'].pop()),
    ]
    for name, mutate in changes:
        bad=copy.deepcopy(rows); mutate(bad)
        try: verify(t,bad)
        except (ValueError, KeyError): print('negative rejected:',name)
        else: raise AssertionError('negative accepted: '+name)
    windows=INV.registry()
    for r in rows:
        s,e=int(r['start'],16),int(r['end'],16)
        overlaps=[w['id'] for w in windows.values() if w['start']<e and s<w['end']]
        print(r['start'], 'bytes',e-s,'current registered overlaps',overlaps)
    print('PASS: 3 FDEs / 295 bytes; 3 incoming sites; 5 outgoing sites; 8 negative controls')
    print('No Rust build or byte equivalence claim. No masks, registration, denominator removal, or gate change.')

if __name__ == '__main__': main()

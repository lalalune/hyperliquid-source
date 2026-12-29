#!/usr/bin/env python3
"""Static comparison of the complete 326-byte RPC constructor."""
import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--objects', type=Path, help='output of build.sh')
parser.add_argument('--record', action='store_true')
parser.add_argument('--sources', action='store_true')
parser.add_argument('--self-test', action='store_true')
args = parser.parse_args()
ROOT = args.root.resolve()
OUT = args.objects.resolve() if args.objects else None
os.chdir(ROOT)
WI = ROOT / 'research/work-items'
PREV = WI / 'RE-009-i3910-writer-reference'
ROUTERS = WI / 'RE-009-i3910-router-reference'
sys.path.insert(0, str(PREV))
import blind  # noqa: E402
import children  # noqa: E402
import link  # noqa: E402
import resolve  # noqa: E402

refs, verify, require, digest = blind.refs, blind.verify, blind.require, blind.digest
START = 0x5b57a00
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MODES = ['locals', 'stream', 'pending']


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def one(rows):
    item, = [r for r in rows if r['start'] == hex(START)]
    return item


def compare_copy(path, new):
    if args.record:
        path.write_text(json.dumps(new, indent=2) + '\n', encoding="utf-8")
    require(read(path) == new, path.name + ' changed')


def rebuild(target):
    library = refs.placer.library()
    # Preserve the predecessor's full seven-caller withholding protocol.
    plans = []
    for fill in (0, 0xcc):
        hidden = blind.blind(target.elf, fill)
        plan = one(blind.projections(OUT / 'locals/objects', hidden, library))
        plans.append(plan)
        del hidden
    require(plans[0] == plans[1], 'candidate list depends on masked operands')
    selected = []
    for mode in MODES:
        item, = refs.windows(OUT / mode / 'objects', target, [START], library)
        item.pop('body')
        item['harness'] = 'construct-followup-' + mode
        verify.check(target, item)
        print(mode, verify.summary([item]))
        selected.append(item)
    link.load(OUT / 'locals/shard-router', selected[0], refs)
    # children.collect uses the old writer-reference-<folder> naming convention.
    nested = children.collect(OUT, [dict(selected[0], harness='writer-reference-locals')], target)
    children.check(target, selected[:1], nested)
    compare_copy(HERE / 'records.json', selected[:1])
    compare_copy(HERE / 'controls.json', selected[1:])
    compare_copy(HERE / 'compiler.json', plans[0])
    compare_copy(HERE / 'children.json', nested)


def compare(target, item, controls):
    prior = one(read(PREV / 'records.json'))
    verify.check(target, prior)
    check = [item] + controls
    require([r['harness'] for r in check] == ['construct-followup-' + m for m in MODES], 'trial identity')
    expected = [[], [39, 60], [267, 280, 295, 308]]
    for record, misses in zip(check, expected, strict=True):
        verify.check(target, record)
        for key in ('start', 'bytes', 'sha256', 'symbol'):
            require(record[key] == prior[key], 'same full caller ' + key)
        require(len(record['fields']) == 13 and record['bytes'] == 326, 'denominator')
        require([f['offset'] for f in record['fields'] if f['class'] not in refs.SAME] == misses,
                'control changed ' + record['harness'])
        for x, y in zip(record['fields'], prior['fields'], strict=True):
            require(all(x[k] == y[k] for k in ('offset', 'kind', 'delta', 'to')), 'changed relocation')
    require(controls[0]['fields'] == prior['fields'], 'stream control no longer reproduces predecessor')
    gained = []
    for f, old in zip(item['fields'], prior['fields'], strict=True):
        if old['class'] in refs.SAME:
            require(f == old, 'prior positive changed')
        else:
            require(old['compiled']['size'] == 1053 and f['compiled']['size'] == 1056, 'router extent')
            require(f['class'] == 'code', 'router class')
            gained.append((f['offset'], f['to']))
    require(gained == [(39, '0x57c58d0'), (60, '0x57c6110')], 'gain list')
    print('PASS 11 prior field records identical, gained', gained)
    print('PASS', verify.summary([item]))
    # Equality of the two reachable router forms cannot order them.
    helpers = read(ROUTERS / 'review.json')
    first, second = [r for r in helpers if r['start'] in ('0x57c58d0', '0x57c6110')]
    for helper in (first, second):
        verify.check(target, helper)
        require(helper['sha256'] == item['fields'][0]['compiled']['sha256'], 'helper form')
    keys = lambda row: [(f['offset'], f['kind'], f['delta'], f['to']) for f in row['fields']]
    require(len(first['fields']) == 37 and keys(first) == keys(second), 'distinct router layouts')
    print('LIMIT both router copies agree outside the 37 fields and name the same 37 destinations')


def arguments(code):
    """Decode both call sequences, including selectors and the shared hub."""
    import capstone as cs
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code, START))
    seen = []
    for j, call in enumerate(ins):
        k = call.address - START + 1
        if k not in (39, 60):
            continue
        dest, selector, hub = ins[j-3:j]
        require(call.mnemonic == 'call' and call.operands[0].type == X86_OP_IMM, 'direct route call')
        require([x.mnemonic for x in (dest, selector, hub)] == ['lea', 'mov', 'mov'], 'routing sequence')
        require(all(x.operands[0].type == X86_OP_REG and x.reg_name(x.operands[0].reg) == r
                    for x, r in ((dest, 'rdi'), (selector, 'esi'), (hub, 'rdx'))), 'routing ABI')
        require(dest.operands[1].type == X86_OP_MEM and dest.reg_name(dest.operands[1].mem.base) == 'rsp'
                and not dest.operands[1].mem.index, 'stack result')
        require(selector.operands[1].type == X86_OP_IMM and hub.op_str == 'rdx, r15', 'route arguments')
        seen.append((k, dest.operands[1].mem.disp, selector.operands[1].imm))
    require(seen == [(39, 176, 21), (60, 424, 22)], 'selector order or return slots')
    return seen


def predict(target, item, plan):
    require((plan['start'], plan['symbol']) == (hex(START), item['symbol']), 'compiler identity')
    body = bytes.fromhex(plan['compiler'])
    fields = item['fields']
    require(len(body) == 326 and digest(body) == item['sha256'], 'prelink body')
    hidden = blind.blind(target.elf)
    refine = resolve.witnesses(hidden)
    choices = []
    proposal = bytearray(body)
    for f, c in zip(fields, plan['fields'], strict=True):
        off = f['offset']
        require((off, f['kind']) == (c['offset'], c['kind']) and body[off:off+4] == bytes(4), 'compiler field')
        how, vals = refine(START, dict(offset=off, compiled=f['compiled']), [int(v, 16) for v in c['candidates']])
        if len(vals) == 1:
            struct.pack_into('<i', proposal, off, vals[0] - START - off - 4)
        choices.append(dict(offset=off, rule=how, allowed=list(map(hex, vals))))
    del hidden
    # Reveal target fields only for comparison. Do not force an assignment.
    actual = target.elf.body(START, len(body))
    require(arguments(body) == arguments(actual), 'caller binding')
    print('PASS both selector and result-slot bindings', arguments(body))
    for row in choices:
        at = START + row['offset']
        observed = hex(at + 4 + target.node.displacement(at))
        row.update(observed=observed, status=('unique' if row['allowed'] == [observed] else
                   'ambiguous' if observed in row['allowed'] else 'miss'))
    categories = Counter(row['status'] for row in choices)
    require(categories == {'unique': 8, 'ambiguous': 5}, 'prediction scope')
    require(choices[0]['allowed'] == choices[1]['allowed'] == ['0x3d4c7c0', '0x57c58d0', '0x57c6110'],
            'router candidate set')
    totals = dict(raw_equal=sum(x == y for x, y in zip(body, actual, strict=True)),
                  proposal_equal=sum(x == y for x, y in zip(proposal, actual, strict=True)),
                  actual_sha256=digest(actual), proposal_sha256=digest(proposal))
    print('PASS withheld predictions', dict(categories), totals)
    return dict(target=TARGET, fields=choices, **totals)


def corrupt(target, item):
    n = 0
    for i, change in [
        (0, lambda r, f: f.update(to='0x57c6110')),
        (1, lambda r, f: f.update(to='0x57c58d0')),
        (0, lambda r, f: f['compiled'].update(size=1053)),
        (1, lambda r, f: f['compiled'].update(sha256='0' * 64)),
        (3, lambda r, f: f['compiled'].update(data='00' + f['compiled']['data'][2:])),
        (7, lambda r, f: f['compiled'].update(size=147)),
        (8, lambda r, f: r['fields'].remove(f)),
        (11, lambda r, f: f['compiled'].update(undefined='missing')),
        (12, lambda r, f: r.update(sha256='0' * 64)),
    ]:
        bad = copy.deepcopy(item)
        change(bad, bad['fields'][i])
        try:
            verify.check(target, bad)
        except (ValueError, SystemExit, AssertionError):
            n += 1
        else:
            raise ValueError('damaged record accepted at field ' + str(i))
    print('PASS', n, 'damaged records rejected')


def main():
    target = refs.Target()
    require(digest(target.elf.data) == TARGET, 'wrong node')
    require(not args.record or OUT, '--record requires --objects')
    if args.sources:
        for line in (HERE / 'inputs.sha256').read_text(encoding="utf-8").splitlines():
            h, path = line.split('  ', 1)
            require(digest((ROOT / path).read_bytes()) == h, path)
        print('PASS source list')
    if OUT:
        rebuild(target)
    item, = read(HERE / 'records.json')
    compare(target, item, read(HERE / 'controls.json'))
    compare_copy(HERE / 'comparison.json', predict(target, item, read(HERE / 'compiler.json')))
    children.check(target, [item], read(HERE / 'children.json'))
    if args.self_test:
        corrupt(target, item)


if __name__ == '__main__':
    main()

"""Offline #115 comparison. Every case stands on its own map, source and compiler output."""
from collections import Counter
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import gzip
import shlex
import struct
import sys

from capture_lld import B, BODY, HERE, NODE, S, STARTS, c, sha, require
from logs_lld import summary, symbols

SCANNER, PAIR, PROJECTION, _ = STARTS
DROPS = HERE.with_name('RE-009-i3910-value-drops')
spec = spec_from_file_location('archive_scan_35', S/'replay.py')
parent = module_from_spec(spec)
spec.loader.exec_module(parent)

PIPE = 'cgscc(inline,function(simplifycfg)),cgscc(argpromotion),thinlto<O2>'
PROFILES = {'plain': 'thinlto<O2>', 'early': PIPE, 'joint': 'require<profile-summary>,'+PIPE,
            'keepref': 'require<profile-summary>,'+PIPE.replace('cgscc(argpromotion),', '')}
LOSSES = {'plain': [[], [0x2b, 0x233], []], 'keepref': [[], [0x2b, 0x233], []],
          'early': [[0x3ca], [], [], [0x31, 0x161]],
          'joint': [[], [], [], [0x31, 0x161]]}


def known():
    """Reuse disjoint assignments including the value-drops placement, never the classifier overlay."""
    for line in (HERE/'witness.sha256').read_text().splitlines():
        digest, name = line.split('  ')
        require(sha(Path(name).read_bytes()) == digest, 'prior drop pins')
    _, placed, _ = parent.evidence()
    record, = [r for r in c.read(DROPS, 'comparison')['records'] if r['start'] == BODY]
    old = c.read(S, 'links')['dce']['rows']
    old += [c.read(B, 'links')['key3']['rows'][2]]
    require(old[-1]['sha256'] == record['object_sha256'], 'pre-existing block model')
    start = record['source_offset']
    body = (DROPS/'placed.bin').read_bytes()[start:start+record['size']]
    require(sha(body) == record['placed_sha256'], 'pre-existing block placement')
    placed[BODY] = body
    return old, placed, record


def get(row, offset):
    item, = [f for f in row['fields'] if f['offset'] == offset]
    return item


def verify_map(lines, sample):
    member = sample['map_member']
    site = int(sample['start'], 16)
    actual = sample['et_rel']
    entries = set()
    hits = []
    for line in lines:
        if ':(.text.' not in line:
            continue
        va, _, size, _, rest = line.strip().split(None, 4)
        key, name = rest.rstrip(')').split(':(', 1)
        if Path(key).name == member:
            entries.add((name, int(size, 16)))
            if int(va, 16) == site:
                hits.append((name, int(size, 16)))
    require(len(entries) == sample['live_sections'] and
            hits == [(actual['section'], len(bytes.fromhex(sample['code'])))], 'object/map mismatch')


def inspect(target, old, placed, record, key, packet, quiet=False):
    rows, links = packet['rows'], packet['links']
    losses = LOSSES[key]
    require(len(rows) == len(links) == len(losses), 'profile scope')
    for i, (row, link, missing) in enumerate(zip(rows, links, losses, strict=True)):
        start = STARTS[i]
        require(row['start'] == hex(start) and row['harness'] == HERE.name+'/'+key, 'identity')
        require('body' not in row and row['symbol'] == old[i]['symbol'], 'compiler specialization')
        require(link['image_sha256'] == links[0]['image_sha256'], 'mixed ELF')
        obj = link['et_rel']
        require(packet['objects'][obj['member'].removesuffix('.o')] == obj['sha256'], 'cache object')
        require(obj['frame'] == link['unwind'] == c.unwind(target.elf.frame(start)), 'raw unwind, including padding')
        require(len(link['unwind']['sites']) == (15, 14, 7, 6)[i], 'LSDA sites')
        c.object_fields(target, row, link)
        # The early negative deliberately loses the grow_one reference.
        baseline = row if key == 'early' and i == 0 else old[i]
        raw, live = c.scan.check_one(target, row, link, baseline, placed[start])
        require([f['offset'] for f in row['fields'] if f['class'] not in c.refs.SAME] == missing, 'dissent')
        changed = [a['offset'] for a,b in zip(row['fields'], old[i]['fields'], strict=True) if a != b]
        expected = [[0x3ca] if key == 'early' else [], [] if key in ('plain','keepref') else [0x2b,0x233],
                    [], [0x31,0x161]][i]
        require(changed == expected, 'unexpected change of prior measurements')
        for field in row['fields']:
            detail = get(link, field['offset'])
            if 'rejected_code' in detail:
                got = len(bytes.fromhex(detail['rejected_code']))
                require(got == (148, 429, None, 1008)[i], 'negative helper extent')
        if start == BODY:
            predicted = bytearray.fromhex(link['object'])
            for field, proof in zip(row['fields'], record['fields'], strict=True):
                at = field['offset']
                require((at, field['kind'], field['delta']-4) ==
                        (proof['offset'], proof['kind'], proof['addend']), 'block role')
                struct.pack_into('<i', predicted, at, proof['destination'] + proof['addend'] - start - at)
            require(bytes(predicted) == placed[BODY], 'independent block destinations')
            require(get(link,0x31)['to'] == get(link,0x161)['to'], 'transaction helpers')
            require(get(row,0x31)['to'] == get(row,0x161)['to'] == '0x23001a0', 'node transactions')
            require(target.elf.fdes[0x23001a0]['end'] == 0x23001a0+330, 'node transaction extent')
        if not quiet:
            total = len(row['fields'])
            print(key, hex(start), '->', link['start'], 'object', raw, 'PIE', live,
                  'previous placement', len(placed[start]), 'sites', len(link['unwind']['sites']),
                  'references', f'{total-len(missing)}/{total}', 'lost', list(map(hex,missing)))
    parent.direct(rows[0], links[0], links[1], 0x4f9)
    parent.direct(rows[0], links[0], links[2], 0x4c5)
    require(len(links[2]['et_rel']['names']) == 9, 'projection aliases')
    if key in ('plain','keepref'):
        left, right = (get(links[1], at) for at in (0x2b,0x233))
        require(left['to'] == right['to'] and left['rejected_code'] == right['rejected_code'], 'joint dissent')
        return
    require(links[1]['map_member'] == links[3]['map_member'] and
            links[1]['et_rel']['sha256'] == links[3]['et_rel']['sha256'], 'pair and block object')
    for at in (0x2b, 0x233):
        parent.direct(rows[1], links[1], links[3], at)


def log_check(folder, name, packet):
    def read(name_suffix):
        path = folder/'logs'/(name+'.'+name_suffix)
        return gzip.decompress(path.read_bytes()) if name_suffix.endswith('.gz') else path.read_bytes()
    for file in ('compiler.log','application.cmd','archive.cmd'):
        raw = read(file+'.gz' if file.endswith('.log') else file)
        require(sha(raw) == packet['logs'][file], 'log integrity')
    args = shlex.split(read('application.cmd').decode())
    arch = shlex.split(read('archive.cmd').decode())
    require('-Cpasses=function(dce),thinlto-pre-link<O3>' in arch and
            '-Cllvm-args=-inline-threshold=251' in arch and 'codegen-units=32' in arch, 'library profile')
    require(all(f in args for f in ('-Clto=off','-Clinker-plugin-lto','-Copt-level=2',
            '-Clink-arg=--lto-newpm-passes='+PROFILES[name], '-Clink-arg=-Wl,--no-relax',
            '-Clink-arg=-Wl,--mllvm=-x86-relax-relocations=false')), 'root profile')
    for cost in ('inline-memaccess-cost=5','inline-call-penalty=20','inline-cold-callsite-threshold=46'):
        require(('-Clink-arg=-Wl,--mllvm=-'+cost in args) == (name != 'plain'), 'inliner costs')
    lines = read('link.map.gz').decode().splitlines()
    for item in packet['links']:
        verify_map(lines, item)
    inputs = {n: h for h,n in map(str.split,read('remarks.sha256.gz').decode().splitlines())}
    roles = dict(map(str.split,read('roles').decode().splitlines()))
    require(set(roles) == set(symbols(packet['links'])), 'role set')
    verdicts = set()
    for role, source in roles.items():
        raw = read(role+'.yaml.gz')
        require(sha(raw) == inputs[source], 'remarks file')
        verdicts.update(summary(raw.decode(), role, packet['links']))
    common = {('prefix clone','Missed',230,225),('prefix clone','Passed',85,225),
              ('receipt queue','Missed',230,225),('receipt queue','Passed',215,225),
              ('optional withdrawals','Missed',70,46),('optional withdrawals','Passed',20,46)}
    expected = {'plain': {('prefix clone','Passed',80,225),('receipt queue','Passed',210,225),
                          ('optional withdrawals','Missed',45,45),('finish_grow','Missed',50,45)},
                'early': common | {('finish_grow','Passed',195,225)},
                'joint': common | {('finish_grow','Missed',60,45)},
                'keepref': (common - {('optional withdrawals','Passed',20,46)}) |
                           {('optional withdrawals','Missed',55,46),('finish_grow','Missed',60,45)}}
    require(verdicts == expected[name], 'inliner decisions')



def controls(t, old, placed, record, packets):
    count = Counter()
    def reject(label, check):
        try:
            check()
        except (AssertionError, KeyError, ValueError):
            count[label] += 1
            return
        raise ValueError(f'accepted damaged {label}')

    def flipped(raw, where):
        data = bytearray.fromhex(raw)
        data[where] ^= 1
        return data.hex()

    def run(bad, pred=placed):
        inspect(t, old, pred, record, 'joint', bad, True)

    joint = packets['joint']
    for i, link in enumerate(joint['links']):
        for f in joint['rows'][i]['fields']:
            off = f['offset']
            bad = deepcopy(joint)
            bad['links'][i]['code'] = flipped(link['code'], off)
            reject('live operand', lambda: run(bad))
            pred = dict(placed)
            va = STARTS[i]
            pred[va] = bytes.fromhex(flipped(placed[va].hex(), off))
            reject('prior placement', lambda: run(joint,pred))
        bad = deepcopy(joint)
        bad['links'][i]['code'] = flipped(link['code'], 0)
        reject('opcode', lambda: run(bad))
        bad = deepcopy(joint)
        bad['links'][i]['et_rel']['relas'][0][2] -= 1
        reject('addend', lambda: run(bad))
        for part in ('cie','cfa','lsda'):
            bad = deepcopy(joint)
            bad['links'][i]['unwind'][part] = flipped(link['unwind'][part], 0)
            reject(part, lambda: run(bad))
        bad = deepcopy(joint)
        bad['links'][i]['et_rel']['frame']['sites'][0][1] += 1
        reject('site', lambda: run(bad))
    bad = deepcopy(joint)
    bad['links'][1] = deepcopy(packets['early']['links'][1])
    reject('crossover', lambda: run(bad))
    bad = deepcopy(joint)
    bad['rows'][3]['fields'][0]['class'] = 'code'
    reject('unearned transaction', lambda: run(bad))
    early = packets['early']
    reject('earlier scanner',lambda: c.scan.check_one(t,early['rows'][0],early['links'][0],old[0],placed[SCANNER]))
    require(count['live operand'] == count['prior placement'] == 90, 'control scope')
    print('Rejected', sum(count.values()), dict(count))


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    t = c.refs.Target()
    require(sha(t.elf.data) == NODE, 'node digest')
    print('Linux node #115',NODE)
    old, placed, record = known()
    data = c.read(out,'links')
    require(tuple(data) == tuple(PROFILES), 'profiles')
    require(c.read(out,'records') == data['joint']['rows'], 'one final comparison')
    require(len({entry['links'][0]['image_sha256'] for entry in data.values()}) == 4, 'four images')
    for key, item in data.items():
        print(key, item['links'][0]['image_sha256'], len(item['objects']), 'cache members')
        inspect(t,old,placed,record,key,item)
        log_check(out,key,item)
    controls(t,old,placed,record,data)


if __name__ == '__main__':
    main()


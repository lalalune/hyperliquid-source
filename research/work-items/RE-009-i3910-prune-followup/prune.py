"""RE-009 #3910. Verify the full prune caller and lower selector in a single PIE."""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SIBLING = Path('research/work-items/RE-009-i3910-save-followup')
sys.path.insert(0, str(SIBLING.resolve()))
import evidence as selector  # noqa: E402
from evidence import (Link, SAVE, TARGET, checkpoint, field_target, find, frame,
                      mask, previous, refs, require, sha, verify)  # noqa: E402
from context import offset_calls  # noqa: E402

PRUNE = 0x38c51f0
COLLECTOR, FORMAT, OFFSET = 0x3d5dab0, 0x41cae90, 0x41c9110
RECORDS, PROOF = HERE/'records.json', HERE/'proof.json'


def collect(target, folder):
    # Both sets of observations must come from the same post-LTO objects and executable.
    scans, witnesses = selector.collect(target, folder, [selector.SELECTOR])
    root = folder/'selector'
    link = Link(root/'probe')
    row, = refs.windows(root, target, [PRUNE], refs.placer.library())
    del row['body']
    start = link.caller(row)
    row['object'] = checkpoint.original(root, row)
    row['link'] = {'start': hex(start), 'code': link.read(start, row['bytes']).hex(),
                   'image_sha256': sha(link.elf.data), 'frame': frame(link, start),
                   'cfa_program': link.elf.frame(start)['cfa'].hex()}
    for f in row['fields']:
        f['linked'] = previous.field(link, start, PRUNE, f, target)
    clock = int(find(row, 0x1eb)['linked']['to'], 16)
    collector = int(find(row, 0xb0)['linked']['to'], 16)
    calls = offset_calls(target, find(row, 0x1eb))
    offset, = {link.destination(clock, k, 4, 0)[0] for k in calls}
    helper = {hex(va): selector.object_definition(root, link, addr)
              for va, addr in [(COLLECTOR, collector), (FORMAT, clock), (OFFSET, offset)]}
    return [row], {'helpers': helper, 'selector': scans[0], 'lower': witnesses[scans[0]['start']]}


def check_call(target, code, address, site, other, symbol, opcode):
    body = bytes.fromhex(code['code'])
    want = bytes.fromhex(opcode)
    require(body[site-len(want):site] == target.read(address + site - len(want), len(want)) == want and
            target.destination(address, site, 4 if opcode == 'e8' else 2, 0) == (other, None) and
            field_target(int(code['start'], 16), body, site) == int(symbol['start'], 16), 'link and node edge')


def check(target, row, proof, base, report=False):
    prior, old, placement = base
    require(row['start'] == hex(PRUNE), 'prune identity')
    before = prior[PRUNE]
    previous.check(target, placement, old, before)
    a, b = previous.check(target, placement, old, row)
    require(row['object'] == before['object'] and row['symbol'] == before['symbol'], 'same full caller')
    for prev, f in zip(before['fields'], row['fields'], strict=True):
        require(all(f[key] == prev[key] for key in ('offset', 'kind', 'delta', 'to')), 'same field')
        if f['offset'] == 0x1eb:
            require(prev['class'] == 'callees' and f['class'] == 'code', 'resolved formatting reference')
        else:
            require(prev['class'] == f['class'], 'regression')
    helpers = proof['helpers']
    require(set(helpers) == set(map(hex, (COLLECTOR, FORMAT, OFFSET))), 'three helper bodies')
    for va, size, fields in [(COLLECTOR, 486, 11), (FORMAT, 14641, 271), (OFFSET, 1791, 18)]:
        helper = helpers[hex(va)]
        code = bytes.fromhex(helper['code'])
        offsets = [k for k, _ in helper['relocations']]
        require(len(code) == size == target.elf.fdes[va]['end'] - va and len(offsets) == fields and
                offsets == sorted(set(offsets)) and all(0 <= k <= size-4 for k in offsets) and
                all(x+4 <= y for x, y in zip(offsets, offsets[1:])), 'helper extent')
        require(sha(mask(target.read(va, size), offsets)) == helper['object_sha256'] ==
                sha(mask(code, offsets)), 'helper body')
        if report:
            print(hex(va), size, 'bytes', fields, 'four-byte RELAs', helper['object_sha256'])
    for k, va, kind, opcode in [(0xb0, COLLECTOR, 4, 'e8'), (0x1eb, FORMAT, 2, '488d05')]:
        f = find(row, k)
        helper = helpers[hex(va)]
        ref = f['compiled']
        require(f['kind'] == kind and f['delta'] == 0 and f['class'] == 'code' and
                ref['function'] == helper['symbol'] and ref['sha256'] == helper['object_sha256'] and
                f['linked']['to'] == helper['start'] and
                ref['fields'] == [o for o, _ in helper['relocations']], 'linked helper identity')
        check_call(target, row['link'], PRUNE, k, va, helper, opcode)
    clock, zone = helpers[hex(FORMAT)], helpers[hex(OFFSET)]
    current = offset_calls(target, find(row, 0x1eb))
    older = json.loads((SAVE/'context.json').read_bytes())['clock'][1]
    require(current == older['calls'] and len(current) == 6 and
            zone['symbol'] == older['name'] and zone['object_sha256'] == sha(bytes.fromhex(older['bytes'])) and
            older['offsets'] == [k for k, _ in zone['relocations']], 'timezone helper')
    for k in current:
        require([k, 4] in clock['relocations'], 'time zone relocation')
        check_call(target, clock, FORMAT, k, OFFSET, zone, 'e8')
    scan = proof['selector']
    require(scan['start'] == hex(selector.SELECTOR) and scan['link']['image_sha256'] ==
            row['link']['image_sha256'], 'same link')
    selector.check(target, scan, proof['lower'], base, not report)
    if report:
        print(hex(PRUNE), 'raw object', a, 'linked', b, 'total', row['bytes'],
              'non-RELA', row['bytes']-4*len(row['fields']), 'sites', row['link']['frame']['sites'])
        print('offset-format calls', current)
        print('prune alone', verify.summary([row]))
        print('selector and prune in one link', verify.summary([scan, row]))


def controls(target, row, proof, base):
    def flip(data, offset):
        blob = bytearray.fromhex(data['code'])
        blob[offset] ^= 1
        data['code'] = blob.hex()
    call = offset_calls(target, find(row, 0x1eb))[-1]
    changes = {
        'caller': lambda r, p: flip(r['link'], 0),
        'LEA': lambda r, p: flip(r['link'], 0x1eb),
        'omitted field': lambda r, p: r['fields'].remove(find(r, 0xb0)),
        'collector': lambda r, p: flip(p['helpers'][hex(COLLECTOR)], 0),
        'format': lambda r, p: flip(p['helpers'][hex(FORMAT)], 0),
        'sixth call': lambda r, p: flip(p['helpers'][hex(FORMAT)], call),
        'timezone load order': lambda r, p: flip(p['helpers'][hex(OFFSET)], 1571),
        'helper masks': lambda r, p: p['helpers'][hex(OFFSET)]['relocations'].pop(),
        'CFI': lambda r, p: r['link']['frame'].update(cfa=''),
        'LSDA': lambda r, p: r['link']['frame'].update(lsda=''),
        'different PIE': lambda r, p: p['selector']['link'].update(image_sha256=''),
        'String cleanup': lambda r, p: flip(p['lower']['0x29e1900'], 0),
        'writable cell': lambda r, p: next(
            f['linked']['cell'] for f in r['fields'] if f['class'] == 'cell').update(sha256=''),
    }
    for name, alter in changes.items():
        r, p = copy.deepcopy(row), copy.deepcopy(proof)
        alter(r, p)
        try:
            check(target, r, p, base)
        except ValueError:
            continue
        raise ValueError('accepted ' + name)
    print('rejected', len(changes), 'controls:', ', '.join(changes))


def portable(rows, proof):
    return (checkpoint.portable([*rows, proof['selector']]),
            selector.portable({hex(PRUNE): proof['helpers'], hex(selector.SELECTOR): proof['lower']}))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--link', type=Path)
    parser.add_argument('--save', action='store_true')
    opts = parser.parse_args()
    require(not opts.save or opts.link, 'only record fresh links')
    target = refs.Target()
    require(sha(target.elf.data) == TARGET, 'wrong binary')
    print('Linux x86-64 node #115 SHA-256', TARGET)
    base = selector.baseline()
    if opts.link:
        rows, proof = collect(target, opts.link)
    else:
        rows, proof = json.loads(RECORDS.read_bytes()), json.loads(PROOF.read_bytes())
    row, = rows
    check(target, row, proof, base, True)
    controls(target, row, proof, base)
    if opts.save:
        for path, data in ((RECORDS, rows), (PROOF, proof)):
            path.write_text(json.dumps(data, separators=(',', ':'))+'\n')
            print('saved', path.name, sha(path.read_bytes()))
    elif opts.link:
        require(portable(rows, proof) == portable(json.loads(RECORDS.read_bytes()), json.loads(PROOF.read_bytes())),
                'different portable evidence')
        print('full rebuild and portable evidence agree')


if __name__ == '__main__':
    main()

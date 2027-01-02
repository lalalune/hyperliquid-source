"""RE-009 #3910. Static checks on a save caller, its dispatcher and a separate negative build."""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path('research/work-items/RE-009-i3910-save-followup').resolve()))
from evidence import (Link, TARGET, baseline, checkpoint, field_target, find, frame,  # noqa: E402
                      mask, previous, refs, require, sha, verify)

WRITER, FIELD, DISPATCH = 0x422f320, 0x154, 0x3d517e0
SYMBOL = '_ZN3rmp6encode4uint10write_uint'
DIGEST = '025a1d9582a66b28e56a448fa3bb8c6d1a8b09be219355a1d235816e22b3af43'
CHILDREN = {
    107: (0x3d51d10, 411, 397), 138: (0x3d51f40, 402, 395), 161: (0x3d520d0, 419, 404),
    257: (0x43bd550, 233, 233), 444: (0x43bd550, 233, 233),
    529: (0x43bd910, 142, 142), 568: (0x43bd910, 142, 142), 610: (0x43bd910, 142, 142),
}
RECORDS, PROOF = HERE/'records.json', HERE/'dispatch.json'


def collect(target, folder, negative):
    root = folder/'save'
    link = Link(root/'probe')
    wanted = [WRITER] if negative else [WRITER, DISPATCH]
    rows = refs.windows(root, target, wanted, refs.placer.library())
    require(sorted(int(r['start'], 16) for r in rows) == sorted(wanted), 'missing or duplicate emitted definition')
    for row in rows:
        del row['body']  # No overlay of captured displacements.
        addr = int(row['start'], 16)
        start = link.caller(row)
        row['object'] = checkpoint.original(root, row)
        row['link'] = {'start': hex(start), 'code': link.read(start, row['bytes']).hex(),
                       'image_sha256': sha(link.elf.data), 'frame': frame(link, start) if addr == WRITER else None,
                       'cfa_program': link.elf.frame(start)['cfa'].hex()}
        for f in row['fields']:
            if addr == WRITER:
                f['linked'] = previous.field(link, start, WRITER, f, target)
            else:
                dest, imported = link.destination(start, f['offset'], f['kind'], f['delta'])
                size = link.elf.fdes[dest]['end'] - dest
                ref = f['compiled']
                require(imported is None and refs.plain(link.elf.names[dest]) == ref['function']
                        and size == ref['size'] and sha(mask(link.read(dest, size), ref['fields'])) == ref['sha256'],
                        'linked dispatcher child')
                f['linked'] = {'to': hex(dest)}
    return sorted(rows, key=lambda r: r['start'] != hex(WRITER))


def check(target, row, proof, base, report=False):
    prior, old, placed = base
    before, negative, helper = prior[WRITER], proof['negative'], proof['dispatcher']
    require(row['start'] == negative['start'] == hex(WRITER) and helper['start'] == hex(DISPATCH), 'scope')
    previous.check(target, placed, old, before)
    previous.check(target, placed, old, negative)
    obj, linked = previous.check(target, placed, old, row)
    require(row['symbol'] == before['symbol'] == negative['symbol'] and
            row['object'] == before['object'] == negative['object'], 'whole writer changed')
    for prior_field, now, control in zip(before['fields'], row['fields'], negative['fields'], strict=True):
        require(all(prior_field[k] == now[k] == control[k] for k in ('offset', 'kind', 'delta', 'to')),
                'field or target drift')
        require(control['class'] == prior_field['class'], 'unexpected control classification')
        if now['offset'] == FIELD:
            require(prior_field['class'] == 'other' and now['class'] == 'code' and
                    prior_field['compiled']['size'] == 788 and control['compiled']['size'] == 658 and
                    control['compiled']['function'] == SYMBOL, 'control dispatcher')
        else:
            require(now['class'] == prior_field['class'] and now['class'] in refs.SAME, 'regression')
    verify.check(target, helper)
    data = helper['link']
    require(data['image_sha256'] == row['link']['image_sha256'], 'separate executables')
    call = find(row, FIELD)
    require(call['to'] == hex(DISPATCH) and call['kind'] == 4 and call['delta'] == 0 and
            call['linked']['to'] == data['start'] == call['linked']['operand_target'] and
            bytes.fromhex(row['link']['code'])[FIELD-1] == 0xe8, 'writer call')
    offsets = [f['offset'] for f in helper['fields']]
    code = bytes.fromhex(data['code'])
    body = bytes.fromhex(helper['object'])
    require(helper['symbol'] == call['compiled']['function'] == SYMBOL and len(code) == len(body) ==
            helper['bytes'] == call['compiled']['size'] == 626 and
            offsets == call['compiled']['fields'] == list(CHILDREN) and mask(code, offsets) == body and
            sha(body) == helper['sha256'] == call['compiled']['sha256'] == DIGEST, 'dispatcher identity')
    seen = {}
    for f in helper['fields']:
        k = f['offset']
        to, n, m = CHILDREN[k]
        child = f['linked']['to']
        require(f['kind'] == 4 and f['delta'] == 0 and code[k-1] == 0xe8 and
                field_target(int(data['start'], 16), code, k) == int(child, 16) and
                seen.setdefault(to, child) == child, 'dispatcher call')
        require(f['to'] == hex(to) and f['compiled']['size'] == n and target.elf.fdes[to]['end'] - to == m
                and f['class'] == ('code' if n == m else 'other'), 'dispatcher child result')
    if report:
        print('writer', hex(WRITER), 'raw object', obj, 'linked', linked, 'total', row['bytes'],
              'non-RELA', row['bytes']-4*len(row['fields']), 'LSDA sites', row['link']['frame']['sites'])
        print('writer', verify.summary([row]))
        print('dispatcher', hex(DISPATCH), DIGEST)
        print('dispatcher', verify.summary([helper]))
        for k, (to, n, m) in CHILDREN.items():
            if n != m:
                print(f'  +{k:#x} to {to:#x} compiled {n}, node {m}')
        print('without second cleanup root, 658-byte dispatcher', verify.summary([negative]))


def controls(target, row, proof, base):
    def flip(r, key, offset):
        b = bytearray.fromhex(r[key])
        b[offset] ^= 1
        r[key] = b.hex()
    cases = {
        'writer object': lambda r, p: flip(r, 'object', 0),
        'writer link': lambda r, p: flip(r['link'], 'code', 0),
        'writer operand': lambda r, p: flip(r['link'], 'code', FIELD),
        'writer target': lambda r, p: find(r, FIELD).update(to='0x0'),
        'writer class': lambda r, p: find(r, FIELD).update({'class': 'other'}),
        'omitted field': lambda r, p: r['fields'].remove(find(r, FIELD)),
        'unwind': lambda r, p: r['link']['frame'].update(cfa=''),
        'exception table': lambda r, p: r['link']['frame'].update(lsda=''),
        'separate PIE': lambda r, p: p['dispatcher']['link'].update(image_sha256=''),
        'helper object': lambda r, p: flip(p['dispatcher'], 'object', 0),
        'helper link': lambda r, p: flip(p['dispatcher']['link'], 'code', 0),
        'helper call': lambda r, p: flip(p['dispatcher']['link'], 'code', 107),
        'helper mask': lambda r, p: p['dispatcher']['fields'].pop(),
        'child mismatch': lambda r, p: find(p['dispatcher'], 161).update({'class': 'code'}),
        'substituted negative': lambda r, p: p.update(negative=r),
    }
    for label, alter in cases.items():
        r, p = copy.deepcopy(row), copy.deepcopy(proof)
        alter(r, p)
        try:
            check(target, r, p, base)
        except ValueError:
            continue
        raise ValueError('accepted ' + label)
    print('rejected', len(cases), 'controls:', ', '.join(cases))


def portable(rows, proof):
    return checkpoint.portable([*rows, proof['dispatcher'], proof['negative']])


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--link', type=Path)
    parser.add_argument('--negative', type=Path)
    parser.add_argument('--save', action='store_true')
    opts = parser.parse_args()
    require(bool(opts.link) == bool(opts.negative) and (not opts.save or opts.link), 'both fresh links required')
    target = refs.Target()
    require(sha(target.elf.data) == TARGET, 'wrong binary')
    print('Linux x86-64 node #115 SHA-256', TARGET)
    base = baseline()
    if opts.link:
        writer, dispatch = collect(target, opts.link, False)
        negative, = collect(target, opts.negative, True)
        rows, proof = [writer], {'dispatcher': dispatch, 'negative': negative}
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

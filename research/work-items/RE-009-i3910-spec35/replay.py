"""Check all three real linked windows, the full counterexamples and caller binding."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import gzip
import shlex
import struct
import sys

sys.dont_write_bytecode = True
from collect import CASES, FROM, HERE, PROJ, c

require, sha = c.require, c.sha
PAIR, ROOT = c.PAIR, c.ARCHIVE
PARENT = HERE.with_name('RE-009-i3910-scan-pair')
ROWS = HERE.with_name('RE-009-i3910-row-link')


def evidence():
    prior = c.read(PARENT, 'links')['251']['rows']
    placed, _ = c.predictions()
    roles = {r['start']: r for r in c.read(ROWS, 'records')['records'] if r['start'] in (PAIR, PROJ)}
    # Re-evaluate every helper operand using the earlier blinded row-layout predictions.
    for start, record in roles.items():
        at = record['source_offset']
        old = (ROWS / 'placed.bin').read_bytes()[at:at+record['size']]
        require(sha(old) == record['placed_sha256'], 'prior placement')
        body = bytearray(c.scan.mask(old, [r['offset'] for r in record['fields']]))
        for field in record['fields']:
            off = field['offset']
            struct.pack_into('<i', body, off, field['destination'] + field['addend'] - start - off)
        require(bytes(body) == old and placed.get(start, old) == old, 'independent destinations')
        placed[start] = old
    return prior, placed, roles


def direct(root, linked, child, offset):
    edge, = [f for f in root['fields'] if f['offset'] == offset]
    detail, = [f for f in linked['fields'] if f['offset'] == offset]
    rel, = [r for r in linked['et_rel']['relas'] if r[0] == offset]
    name = rel[3].removeprefix('.text.')
    require(rel[1:3] == [4, -4] and name in child['et_rel']['names'], 'direct object symbol')
    code = bytes.fromhex(linked['code'])
    position = int(linked['start'], 16) + offset
    dest = position + 4 + struct.unpack_from('<i', code, offset)[0]
    require(code[offset-1] == 0xe8 and hex(dest) == detail['to'] == child['start'], 'actual direct call')
    require(child['image_sha256'] == linked['image_sha256'], 'mixed ELF')
    raw = bytes.fromhex(child['object'])
    reached = bytes.fromhex(child['code'])
    require(detail['linked_sha256'] == sha(reached), 'wrong reached body')
    ref = edge['compiled']
    require(len(raw) == len(reached) == ref['size'] and sha(raw) == ref['sha256'], 'helper bytes')
    require(c.scan.mask(reached, ref['fields']) == raw, 'link relaxation or bad field mask')
    require(ref['fields'] == [r[0] for r in child['et_rel']['relas']], 'reached fields')


def projection_frame(target, raw):
    """Allow only four terminal DW_CFA_nop at the end of the final 8-aligned object FDE."""
    want = c.unwind(target.elf.frame(PROJ))
    got = raw['unwind']
    if got == want:
        return raw
    require(got == dict(want, cfa=want['cfa']+'00000000'), 'unexpected CFI change')
    require(raw['et_rel']['frame'] == got, 'terminal no-ops missing from object')
    digest = sha(bytes.fromhex(got['cfa']))
    expected = c.base.frame(target, PROJ)
    require(raw['frame'] == dict(expected, cfa=digest), 'changed frame hash')
    # This canonical view is for the existing structural comparator only.
    # The retained linked and object frames above are the original untrimmed data.
    return dict(raw, frame=expected, unwind=want, et_rel=dict(raw['et_rel'], frame=want))


def inspect(t, data, key, prior, predictions, roles, quiet=False):
    strong = key in ('dce', 'adce')
    rows, links = data['rows'], data['links']
    require(len(links) == 3 and len(rows) == (3 if strong else 2), 'incomplete profile')
    root, pair = rows[:2]
    require(root['symbol'] == prior[0]['symbol'] and pair['symbol'] == prior[1]['symbol'], 'wrong caller')
    for i, row in enumerate(rows):
        start = int(row['start'], 16)
        link = projection_frame(t, links[i]) if start == PROJ else links[i]
        if not quiet and link is not links[i]:
            print(key, 'projection CFI has four additional terminal DW_CFA_nop in object and PIE')
        require(start == (ROOT, PAIR, PROJ)[i], 'window order')
        require(row['harness'] == HERE.name+'/'+key, 'compiler profile')
        acceptable = prior[i] if i < 2 else row
        raw, live = c.scan.check_one(t, row, link, acceptable, predictions[start])
        c.object_fields(t, row, link)
        if i:
            known = roles[start]
            require(row['sha256'] == known['raw_sha256'], 'old object identity')
            for f, old in zip(row['fields'], known['fields'], strict=True):
                require((f['offset'], f['kind'], f['delta']-4) ==
                        (old['offset'], old['type'], old['addend']), 'placed operand')
        else:
            c.pair_site(start, predictions[start])
        if not quiet:
            matches = sum(f['class'] in c.refs.SAME for f in row['fields'])
            print(key, row['start'], '->', link['start'], 'object', raw, 'PIE', live,
                  'placed', len(predictions[start]), 'of', row['bytes'], 'sites', link['frame']['sites'],
                  'references', f"{matches}/{len(row['fields'])}")
    changed = [f['offset'] for f, before in zip(root['fields'], prior[0]['fields'], strict=True) if f != before]
    require(changed == ([0x4c5] if strong else []), 'only the projection may change')
    bad = [f['offset'] for f in root['fields'] if f['class'] not in c.refs.SAME]
    require(len(root['fields']) == 41 and bad == ([] if strong else [0x4c5]), 'root verdict')
    require([963, 11, 1261, 0] in links[0]['unwind']['sites'], 'growth landing pad')
    misses = [(f['offset'], f['to'], f['compiled']['size']) for f in pair['fields']
              if f['class'] not in c.refs.SAME]
    require(misses == [(0x2b, '0x26ac2d0', 429), (0x233, '0x26ac2d0', 429)], 'pair dissent')
    direct(root, links[0], links[1], 0x4f9)
    direct(root, links[0], links[2], 0x4c5)
    # Other real reader variants can share the projection. Count no extra windows.
    readers = data['readers']
    require(len(readers) == 7, 'other parser variants')
    spans = [(int(links[0]['start'], 16), len(bytes.fromhex(links[0]['code'])))]
    for name, item in readers.items():
        at = int(item['start'], 16)
        raw = bytes.fromhex(item['code'])
        spans.append((at, len(raw)))
        off, = item['fields']
        require(raw[off-1] == 0xe8 and '11BlockReader' in name, 'reader instruction')
        hit = at+off+4+struct.unpack_from('<i', raw, off)[0]
        require(hex(hit) == links[2]['start'], 'reader sharing')
    spans.sort()
    require(all(a+n <= b for (a,n), (b,_) in zip(spans, spans[1:])), 'overlapping readers')
    child = links[2]
    names = child['et_rel']['names']
    require(len(set(names)) == len(names) == 9 and set(map(c.refs.plain, names)) == {FROM}, 'projection aliases')
    projection = bytes.fromhex(child['object'])
    if strong:
        require(all(f['class'] in c.refs.SAME for f in rows[2]['fields']), 'projection references')
        require(projection[0x134:0x13b].hex() == '20c180f9017528', 'and compare jne')
    else:
        detail, = [d for d in links[0]['fields'] if d['offset'] == 0x4c5]
        require(detail['rejected_code'] == child['code'] and len(detail['differences']) == 119
                and detail['differences'][0] == 0x134, 'ordinary discrepancy')
        require(projection[0x134:0x138].hex() == '84c87428', 'test je')
        require(child['et_rel']['bytes'] == child['object'] and child['unwind'] != c.unwind(t.elf.frame(PROJ)),
                'negative frame')
        if not quiet:
            print(key, 'projection 514 bytes, 119 differences, first +0x134; frame differs')


def controls(t, data, old, placed, roles):
    count = Counter()
    def refuse(label, broken, expected=placed):
        try:
            inspect(t, broken, 'dce', old, expected, roles, True)
        except (AssertionError, ValueError):
            count[label] += 1
            return
        raise ValueError('accepted '+label)
    def flip(raw, i):
        return raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
    good = data['dce']
    for n, row in enumerate(good['rows']):
        va = int(row['start'], 16)
        for f in row['fields']:
            off = f['offset']
            bad = deepcopy(good)
            link = bad['links'][n]
            link['code'] = flip(bytes.fromhex(link['code']), off).hex()
            refuse('linked field', bad)
            refuse('placement', good, {**placed, va: flip(placed[va], off)})
        for kind in ('cie', 'cfa', 'lsda', 'personality'):
            bad = deepcopy(good)
            bad['links'][n]['unwind'][kind] = ''
            refuse(kind, bad)
        bad = deepcopy(good)
        bad['links'][n]['unwind']['sites'][0][1] += 1
        refuse('landing range', bad)
    for off in (0x4c5, 0x4f9):
        bad = deepcopy(good)
        next(r for r in bad['links'][0]['et_rel']['relas'] if r[0] == off)[3] = 'wrong'
        refuse('object symbol', bad)
    bad = deepcopy(good)
    bad['links'][2] = data['stock']['links'][2]
    refuse('stock projection', bad)
    bad = deepcopy(good)
    bad['links'][2]['image_sha256'] = '0'*64
    refuse('another ELF', bad)
    bad = deepcopy(good)
    bad['rows'][0]['fields'].pop()
    refuse('lost field', bad)
    bad = deepcopy(good)
    next(iter(bad['readers'].values()))['fields'][0] += 1
    refuse('reader offset', bad)
    bad = deepcopy(good)
    bad['links'][2]['unwind']['cfa'] += '01'
    refuse('CFI trailer', bad)
    print('Rejected', sum(count.values()), dict(count))


def logs(folder, profile, data):
    from logs import addresses
    directory = folder/'logs'
    frame = c.read(directory, profile+'.fde')
    link = data['links'][2]
    obj = link['et_rel']
    require((frame['member'], frame['section']) == (obj['member'], obj['section']), 'FDE origin')
    fde = bytes.fromhex(frame['raw'])
    end = frame['end']
    require(len(fde) == end-frame['start'] == 4+struct.unpack_from('<I', fde)[0] and
            frame['alignment'] == 8 and end % 8 == 0 and frame['next_pc'] == frame['start']+8,
            'object FDE alignment')
    require(fde[16] == 4 and struct.unpack_from('<I', fde, 12)[0] == 514 and
            fde[16:].hex() == obj['frame']['cfa'], 'object FDE bytes')
    for name, digest in data['logs'].items():
        path = directory/(profile+'.'+name)
        if name == 'link.map':
            lines = path.read_text(encoding="utf-8").splitlines()
            require({int(line.split()[0], 16) for line in lines} == addresses(data), 'map addresses')
            for link in data['links']:
                names = link['et_rel']['names']
                rows = [line for line in lines if int(line.split()[0], 16) == int(link['start'], 16)]
                require(any(any(n in line for n in names) and '.rcgu.o:(' in line for line in rows),
                        'map input')
            continue
        raw = (gzip.decompress(path.with_suffix('.log.gz').read_bytes())
               if name == 'compiler.log' else path.read_bytes())
        require(sha(raw) == digest, 'compiler log')
        if name == 'compiler.log':
            require(b'Finished ' in raw, 'incomplete build')
            continue
        args = shlex.split(raw.decode())
        mode = [] if profile == 'stock' else ['-Cno-prepopulate-passes',
                '-Cpasses='+('' if profile == 'explicit' else f'function({profile}),')+'thinlto-pre-link<O3>']
        if name == 'archive.cmd':
            end = ['-Cllvm-args=-inline-threshold=251', *mode, '-Csave-temps']
            require(args[-len(end):] == end and 'codegen-units=32' in args and 'opt-level=3' in args,
                    'archive pass options')
        else:
            require('-Copt-level=2' in args and 'lto=thin' in args and
                    not any(a.startswith('-Cpasses') for a in args), 'application options')


def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    old, placed, roles = evidence()
    target = c.refs.Target()
    require(sha(target.elf.data) == c.TARGET, 'node digest')
    data = c.read(folder, 'links')
    require(tuple(data) == CASES, 'profiles')
    for key, packet in data.items():
        logs(folder, key, packet)
        inspect(target, packet, key, old, placed, roles)
    require(c.read(folder, 'records') == data['dce']['rows'][:1], 'portable caller')
    other = Path(sys.argv[2]) if len(sys.argv) > 2 else folder/'independent'
    require(len(sys.argv) == 2 or other.exists(), 'independent packet absent')
    if other.exists():
        witness = c.read(other, 'links')['dce']
        logs(other, 'dce', witness)
        require(witness['rows'] == data['dce']['rows'] and
                c.read(other, 'records') == data['dce']['rows'][:1], 'changed records')
        print('independent source staging', witness['links'][0]['image_sha256'])
        inspect(target, witness, 'dce', old, placed, roles)
        for va, link in zip((ROOT, PAIR, PROJ), witness['links'], strict=True):
            expected = c.unwind(target.elf.frame(va))
            strict = link['unwind'] == link['et_rel']['frame'] == expected
            print(hex(va), 'raw frame matches in object and PIE', strict)
            require(strict, 'independent raw frame differs')
    controls(target, data, old, placed, roles)
    print('PASS', c.TARGET, 'caller and both live edges')


if __name__ == '__main__':
    main()

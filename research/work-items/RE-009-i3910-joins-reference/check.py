"""Rebuild and replay the three #115 join references. Read-only except --record."""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REF = Path('research/work-items/RE-009-i3910-storage-reference-check').resolve()
sys.path.insert(0, str(REF))
import verify
from verify import refs
from refs import require, uc
from place import SIZES, POLL, JOIN, TWIN, blinded, contract, predict, mask, one, sha

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def frame(elf, a):
    info = elf.frame(a)
    return dict(cfa=info['cfa'].hex(), cie=info['cie'].hex(), lsda=info['lsda'].hex(),
                personality=info['personality'], types=list(info['types']), sites=len(info['sites']))


def compare_frame(lhs, rhs):
    require(lhs == rhs, 'CIE/CFI/LSDA/personality mismatch')


def size(image, a):
    return image.elf.fdes[a]['end'] - a


class Link(refs.Target):
    """Use the linker's retained .rela.text and emitted PIE instructions, including TLS relaxation."""
    def __init__(self, path):
        self.elf = uc.Image(path.read_bytes())
        self.node = refs.placer.Node(self.elf, [])
        self.imports = {slot: name for name, slots in self.node.imports.items() for slot in slots}
        self.plt = {va: name for name, va in self.node.plt.items()}
        self.rela = {at: info & 0xffffffff for at, info, add in self.node._rela('.rela.text')}

    def address(self, row):
        return one(va for name, va in self.elf.symbols.items() if refs.plain(name) == row['symbol']
                   and va in self.elf.fdes and size(self, va) == row['bytes'])

    def rels(self, a):
        return {i: self.rela[a+i] for i in range(size(self, a)) if a+i in self.rela}

    def follow(self, a, offset):
        return self.destination(a, offset, self.rela[a+offset], 0)[0]


def original(engine, a, row):
    """Unique Rust object definition with the same field widths, raw sizes and relocation kinds."""
    hits = [(obj, s, v) for obj in engine.build.objects for names, s, v, n in obj.functions()
            if n == row['bytes'] and row['symbol'] in map(refs.plain, names)]
    require(len(hits) == 1, 'object definition')
    obj, sec, v = hits[0]
    engine.home = obj, sec, v, a
    raw, masks = obj.body(sec, v, row['bytes'])
    rels = [[off-v, k, plus] for off, (k, _, plus) in sorted(obj.relocations(sec).items())
            if v <= off < v+len(raw)]
    require(sha(raw) == row['sha256'] and list(masks) == [(f['offset'], 4) for f in row['fields']],
            'raw object')
    require([(o, k) for o, k, _ in rels] == [(f['offset'], f['kind']) for f in row['fields']], 'ELF types')
    return raw, rels


def relaxed_poll(t, link, a, engine, f):
    """The object mask starts three bytes early for R_X86_64_GOTTPOFF. Use actual PIE field offsets."""
    obj, sec, v, home = engine.home
    off, target = f['offset'], int(f['to'], 16)
    kind, index, addend = obj.relocations(sec)[v+off]
    _, owner, part, pos, n, _ = engine.entry(obj, index, addend)
    src, masks = owner.body(part, pos, n)
    dest = link.follow(a, off)
    require(n == size(link, dest) == 354 and f['class'] == 'other', 'object TLS control')
    code = link.read(dest, n)
    rels = {loc-pos: k for loc, (k, _, _) in owner.relocations(part).items() if pos <= loc < pos+n}
    require(rels == link.rels(dest) and [i for i, k in rels.items() if k == 22] == [40], 'PIE .rela.text')
    require(uc.same_code(src, masks, code) and owner.relaxed(part, pos, src, code), 'TLS relaxation')
    require(src[37:40].hex() == '4c8b2d' and code[37:40].hex() == '49c7c5', 'GOTTPOFF rewrite')
    found = target + addend in engine.values(obj, kind, index, addend)
    require(found and target in t.node.functions_like(owner, part, pos, n), 'independent poll match')
    original_ref = f['compiled']
    fields = sorted(rels)
    f['compiled'] = dict(original_ref, fields=fields, sha256=sha(mask(code, fields)))
    f['class'] = refs.judge(t, home, f, found)
    require(f['class'] == 'code', 'linked poll code')
    return dict(link=hex(dest), raw=src.hex(), linked=code.hex(), rela=sorted(rels.items()),
                object_ref=original_ref, object_class='other')


def field(link, a, f):
    """Check what this compiled field actually names in the linked image."""
    to, imp = link.destination(a, f['offset'], f['kind'], f['delta'])
    ref = f['compiled']
    if 'function' in ref:
        require(size(link, to) == ref['size'], 'linked FDE')
        require(sha(mask(link.read(to, ref['size']), ref['fields'])) == ref['sha256'], 'linked callee')
    elif 'undefined' in ref:
        require((imp or link.elf.names.get(to)) == ref['undefined'], 'linked allocator/import')
    elif 'location' in ref:
        require(link.location(to) == ref['location'], 'linked source coordinate')
    elif 'arms' in ref:
        n = len(ref['arms'])
        entries = struct.unpack(f'<{n}i', link.read(to, 4*n))
        require([to + x - a for x in entries] == ref['arms'], 'linked dispatch')
    elif 'data' in ref:
        raw = bytes.fromhex(ref['data'])
        data = link.read(to, len(raw))
        require(refs.raw_equal.closure.masked(data, [(o, 8) for o in ref['pointers']]) == raw, 'linked data')
        for o in ref['pointers']:
            require(link.read(link.node.pointer[to+o], 17) == b'evm_archive_block', 'linked point label')
    else:
        raise ValueError('unknown referent')
    return imp or hex(to)


def chain(t, link, x, y, path):
    """Follow specific linked direct calls to test the first equal or divergent descendants."""
    out = []
    for off in path:
        require(link.read(x+off-1, 1) in (b'\xe8', b'\xe9') and
                link.read(x+off-1, 1) == t.read(y+off-1, 1), 'direct branch')
        x = link.follow(x, off)
        y = t.destination(y, off, 4, 0)[0]
        n, m = size(link, x), size(t, y)
        fields = sorted(link.rels(x))
        code = link.read(x, n)
        equal = n == m and mask(code, fields) == mask(t.read(y, n), fields)
        out.append(dict(offset=off, linked=hex(x), target=hex(y), symbol=refs.plain(link.elf.names[x]),
                        size=n, target_size=m, fields=fields, sha256=sha(mask(code, fields)), equal=equal))
    return out


def collect(t, folder):
    link = Link(folder/'probe')
    lib = refs.placer.library()
    rows = sorted(refs.windows(folder, t, SIZES, lib), key=lambda r: int(r['start'], 16))
    require([int(r['start'], 16) for r in rows] == list(SIZES), 'three matched functions')
    build = refs.placer.Build([path.read_bytes() for path in sorted(folder.glob('probe.*.o'))], lib)
    engine = refs.deep.Placer(t.node, build)
    evidence = {}
    for row in rows:
        # Never use the overlaid bytes offered by refs.windows.
        del row['body']
        row['harness'] = 'joins-reference'
        a, src = int(row['start'], 16), link.address(row)
        verify.check(t, row)
        raw, rels = original(engine, a, row)
        require(link.rels(src) == {o:k for o,k,_ in rels}, 'PIE retained RELA')
        linked = link.read(src, len(raw))
        require(mask(linked, link.rels(src)) == raw, 'root object/PIE')
        frame_link, actual = frame(link.elf, src), frame(t.elf, a)
        compare_frame(frame_link, actual)
        print(row['start'], 'linked', hex(src), 'frame', len(bytes.fromhex(actual['cfa'])),
              'LSDA', len(bytes.fromhex(actual['lsda'])), 'sites', actual['sites'])
        ev = evidence[row['start']] = dict(raw=raw.hex(), rels=rels, linked=linked.hex(),
                                           link=hex(src), frame=frame_link)
        if a == POLL:
            f = next(f for f in row['fields'] if f['offset'] == 0x190)
            ev['tls'] = relaxed_poll(t, link, src, engine, f)
            paths = [[0x16f, 0x296], [0x190, 0x11c], [0x190, 0x150], [0x257, 0x38]]
        else:
            paths = [[0x38, 0x22, 0x42, 0x95], [0x38, 0x36, 0x25]]
        ev['destinations'] = [field(link, src, f) for f in row['fields']]
        ev['paths'] = [chain(t, link, src, a, path) for path in paths]
        for path in ev['paths']:
            print('  ', ' '.join(f"{f['offset']:#x}/{f['size']}:{f['target_size']}:{f['equal']}" for f in path))
        verify.check(t, row)
    print(verify.summary(rows))
    return rows, evidence

def refused(fn, *args):
    try:
        fn(*args)
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError('corruption accepted')


def check_path(t, path, expected, parent=POLL):
    require(len(path) == len(expected), 'descendant count')
    for step, want in zip(path, expected):
        off, n, m, equal = want
        addr = int(step['target'], 16)
        require(t.read(parent + off - 1, 1) in (b'\xe8', b'\xe9')
                and t.destination(parent, off, 4, 0) == (addr, None), 'descendant target')
        parent = addr
        require((step['offset'], step['size'], size(t, addr), step['equal']) == (off, n, m, equal)
                and step['target_size'] == m, 'unexpected descendant')
        ok = n == m and sha(mask(t.read(addr, n), step['fields'])) == step['sha256']
        require(ok == equal, 'descendant comparison')


def check(t, rows, ev):
    old = {r['start']: r for r in json.loads((verify.RECORDS.parents[1] / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_bytes()) if int(r['start'], 16) in SIZES}
    require(set(old) == set(ev) and [int(r['start'], 16) for r in rows] == list(SIZES), 'three roots')
    print('baseline', verify.summary(list(old.values())))
    nested = next(f for r in rows if r['start'] == hex(POLL) for f in r['fields'] if f['offset'] == 0x393)
    bases = contract(blinded(t), nested['compiled'])
    require(contract(blinded(t, 0), nested['compiled']) == bases, 'blind-fill invariance')
    counts = dict(destination=0, predicted=0, omission=0, class_change=0, code=0, unwind=0)
    for row in rows:
        a, name = int(row['start'], 16), row['start']
        record, prior = ev[name], old[name]
        raw, linked = bytes.fromhex(record['raw']), bytes.fromhex(record['linked'])
        fs, rels = row['fields'], record['rels']
        require(sha(raw) == row['sha256'] == prior['sha256'], 'root code')
        require(raw == mask(linked, [f['offset'] for f in fs]), 'linked bytes')
        require(len(record['destinations']) == len(rels) == len(fs) == len(prior['fields']), 'field count')
        require([[f['offset'], f['kind']] for f in fs] == [rel[:2] for rel in rels], 'RELA')
        placed = predict(a, raw, rels, bases[a])
        actual = t.elf.body(a, len(raw))
        require(placed == actual, 'independent placement')
        require(record['bases'] == [bases[a][f['offset']] for f in fs], 'stored placement')
        compare_frame(record['frame'], frame(t.elf, a))
        verify.check(t, prior)
        verify.check(t, row)
        for i, (prev, f) in enumerate(zip(prior['fields'], fs)):
            require(all(f[k] == prev[k] for k in ('offset','kind','delta','to')), 'prior operand')
            require(prev['class'] not in verify.SAME or f['class'] in verify.SAME, 'regression')
            off = f['offset']
            bad = copy.deepcopy(row)
            bad['fields'][i]['to'] = 'wrong'
            refused(verify.check, t, bad)
            counts['destination'] += 1
            bad = copy.deepcopy(row)
            bad['fields'].pop(i)
            refused(verify.check, t, bad)
            counts['omission'] += 1
            bad = copy.deepcopy(row)
            bad['fields'][i]['class'] = 'cell'
            refused(verify.check, t, bad)
            counts['class_change'] += 1
            wrong = {**bases[a], off: bases[a][off] + 1}
            require(predict(a, raw, rels, wrong) != actual, 'wrong placement')
            counts['predicted'] += 1
            if f['class'] == 'code':
                bad = copy.deepcopy(row)
                bad['fields'][i]['compiled']['sha256'] = '0' * 64
                refused(verify.check, t, bad)
                counts['code'] += 1
        for k in ('cie', 'cfa', 'lsda', 'personality'):
            refused(compare_frame, dict(record['frame'], **{k: ''}), frame(t.elf, a))
            counts['unwind'] += 1

        paths = record['paths']
        if a == POLL:
            tls = record['tls']
            original, result = bytes.fromhex(tls['raw']), bytes.fromhex(tls['linked'])
            require(original[37:40].hex() == '4c8b2d' and result[37:40].hex() == '49c7c5', 'TLS opcode')
            require([o for o,k in tls['rela'] if k == 22] == [40], 'TLS relocation')
            f = next(f for f in fs if f['offset'] == 0x190)
            require([o for o,k in tls['rela']] == f['compiled']['fields'], 'linked TLS mask')
            require(sha(mask(result, f['compiled']['fields'])) == f['compiled']['sha256'], 'TLS referent')
            require(refs.judge(t, a, dict(f, compiled=tls['object_ref'])) == tls['object_class'] == 'other',
                    'retain failed object-only comparison')
            check_path(t, paths[0], [(0x16f,747,747,True), (0x296,209,209,True)])
            for i, offset in ((1,0x11c), (2,0x150)):
                check_path(t, paths[i], [(0x190,354,354,True), (offset,214,904,False)])
            check_path(t, paths[3], [(0x257,227,227,True),(0x38,58,58,True)])
            require(paths[3][0]['linked'] == ev[hex(JOIN)]['link'], 'same linked join wrapper')
        else:
            check_path(t, paths[0], [(0x38,58,58,True), (0x22,110,110,True),
                                     (0x42,167,167,True), (0x95,159,159,True)], a)
            check_path(t, paths[1], [(0x38,58,58,True), (0x36,51,51,True), (0x25,171,169,False)], a)
        print(name, 'raw', sha(raw), 'placed', sha(placed), 'linked', sha(linked),
              'changed', ' '.join(hex(f['offset']) for i, f in enumerate(fs)
                                  if f['class'] != prior['fields'][i]['class']))
    require(all(f['class'] in verify.SAME for r in rows for f in r['fields']), 'unmatched reference')
    print('controls', counts)
    print('PASS', verify.summary(rows))



def negatives(t, root, row):
    """Both controls preserve the 967-byte reader before relocation but break its call target."""
    controls = {}
    for profile, off in [('private_io', 0x16f), ('short_poll', 0x190)]:
        link = Link(root/profile/'probe')
        a = link.address(row)
        f = next(f for f in row['fields'] if f['offset'] == off)
        require(sha(mask(link.read(a, row['bytes']), link.rels(a))) == row['sha256'], 'negative root')
        refused(field, link, a, f)
        to = link.follow(a, off)
        data = link.read(to, size(link, to))
        controls[profile] = dict(offset=off, body=data.hex(), rels=sorted(link.rels(to).items()))
        if off == 0x16f:
            io = chain(t, link, a, POLL, [off, 0x296])
            controls[profile]['path'] = io
    return controls


def check_negatives(t, ev):
    require(set(ev) == {'short_poll', 'private_io'}, 'negative builds')
    bad = ev['private_io']
    raw = bytes.fromhex(bad['body'])
    fields = [o for o,k in bad['rels']]
    actual = t.read(0x2b3ddb0, 747)
    diff = [i for i,(x,y) in enumerate(zip(mask(raw, fields), mask(actual, fields), strict=True)) if x != y]
    require(diff == [0x291] and raw[0x291] == 0x8b and actual[0x291] == 0x8d, 'I/O argument control')
    check_path(t, bad['path'], [(0x16f,747,747,False), (0x296,206,209,False)])
    require(len(bytes.fromhex(ev['short_poll']['body'])) == 343 and size(t, 0x2e4b3d0) == 354,
            'short poll control')
    print('rejected linked variants: spawn +0x291 MOV vs LEA, I/O drop 206 vs 209 B, poll 343 vs 354 B')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', type=Path)
    ap.add_argument('--record', action='store_true')
    args = ap.parse_args()
    require(args.build or not args.record, '--record needs --build')
    t = refs.Target()
    require(sha(t.elf.data) == TARGET, 'wrong input')
    print('Linux x86-64 node #115', TARGET)
    records, evidence = HERE/'records.json', HERE/'link.json'
    rejects = HERE/'rejects.json'
    if args.build:
        rows, ev = collect(t, args.build/'link')
        bad = json.loads(json.dumps(negatives(t, args.build, rows[1])))
        check_negatives(t, bad)
        nested = next(f for r in rows if r['start'] == hex(POLL) for f in r['fields'] if f['offset'] == 0x393)
        bases = contract(blinded(t), nested['compiled'])
        for row in rows:
            a = int(row['start'], 16)
            ev[row['start']]['bases'] = [bases[a][f['offset']] for f in row['fields']]
        ev = json.loads(json.dumps(ev))
        check(t, rows, ev)
        if args.record:
            rejects.write_text(json.dumps(bad, indent=2) + '\n', encoding="utf-8")
            records.write_text(json.dumps(rows, indent=2) + '\n', encoding="utf-8")
            evidence.write_text(json.dumps(ev, indent=2) + '\n', encoding="utf-8")
        else:
            require(bad == json.loads(rejects.read_bytes()), 'rejection evidence changed')
            require(rows == json.loads(records.read_bytes()), 'records changed')
            require(ev == json.loads(evidence.read_bytes()), 'link evidence changed')
    else:
        check_negatives(t, json.loads(rejects.read_bytes()))
        check(t, json.loads(records.read_bytes()), json.loads(evidence.read_bytes()))


if __name__ == '__main__':
    main()

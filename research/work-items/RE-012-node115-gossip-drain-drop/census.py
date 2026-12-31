"""Compare a linked drain future destructor with #115. No execution of either ELF."""
import argparse
import json
import struct
from pathlib import Path
from runpy import run_path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIR = ROOT / 'research/work-items/RE-012-node115-runtime-high-cache-pair/verify.py'
pair = run_path(str(PAIR))
w, nv = pair['w'], pair['nv']
require, sha = w.require, w.sha
START, SIZE, CHILD = 0x5a49ed0, 226, 0x5a3c400
NEW = (START,)
WINDOW_PREFIX = 'node115-gossip-drain-drop-'
SITES = {75: 'body', 101: 'rows', 115: 'acquire', 129: 'send', 137: 'iterator',
         181: 'rows', 194: 'iterator', 202: w.PANIC, 222: w.RESUME}


def function(image, fragment, size=None):
    table = image.elf.get_section_by_name('.symtab')
    sym, = (s for s in table.iter_symbols() if 'drop_in_place' in s.name and fragment in s.name
            and (size is None or s['st_size'] == size))
    va, n = sym['st_value'], sym['st_size']
    require(sym['st_info']['type'] == 'STT_FUNC' and n > 0, 'function symbol')
    return sym, image.read('.text', va, n)


def caller(target):
    va = 0x5a82670
    f, = target.frames[va]
    require(f['end'] == 0x5a89535, 'poll FDE')
    raw = target.read('.text', va, f['end'] - va)
    calls = {0x5a84a79: START, 0x5a84951: 0x5a3d370, 0x5a8495b: 0x59d3250,
             0x5a84a60: 0x5a4a380, 0x5a849d1: 0x5a41650}
    for site, to in calls.items():
        off = site - va
        require(raw[off] == 0xe8 and w.dest(raw, va, off + 1) == to, 'poll xref')
    # Establish the drain base and both selector positions on the resume path.
    spans = {}
    for site, expected in [(0x5a82888, '488d83c902000048894424200fb683c90200004c8db328020000'),
                           (0x5a828a2, '488d0d4f72ebfa486304814801c8ffe0'),
                           (0x5a841f9, '488b83a0020000488b8ba802000048898bb0020000c683c802000000'
                                        '48c1e1044801c148898328020000488983300200004c89a338020000'
                                        '48898b40020000'),
                           (0x5a849bd, '80bbc8020000000f849b000000488dbb98020000'),
                           (0x5a84a65, 'c683c802000000488b442420c60002488b7c2438')]:
        code = raw[site-va:site-va+len(expected)//2]
        require(code.hex() == expected, 'drain state')
        spans[hex(site)] = code.hex()
    jump = w.dest(raw, va, 0x5a828a5-va)
    require(jump == 0x939af8, 'resume table base')
    data = target.read('.rodata', jump, 24)
    entries = [jump + delta for delta in struct.unpack('<6i', data)]
    require(entries == [0x5a828b2, 0x5a82ba6, 0x5a82b8f, 0x5a8299a, 0x5a82961, 0x5a8296b],
            'resume entries')
    return dict(f, sha256=sha(raw), calls=calls, spans=spans, resume_table=jump,
                data_hex=data.hex(), destinations=entries)


def collect(image, target):
    func, source = function(image, 'cache_pair..drain_path..drain..')
    owners, ordinary = function(image, 'drop_in_place$LT$cache_pair..CachePair$GT$', 97)
    va = func['st_value']
    require(len(source) == SIZE, 'drain size')
    captured = target.read('.text', START, SIZE)
    table = image.elf.get_section_by_name('.symtab')
    relocs = list(image.elf.get_section_by_name('.rela.text').iter_relocations())

    def fields(sym):
        found = {}
        for r in relocs:
            off = r['r_offset'] - sym['st_value']
            if 0 <= off < sym['st_size']:
                require(off not in found, 'duplicate relocation')
                s = table.get_symbol(r['r_info_sym'])
                found[off] = r['r_info_type'], r['r_addend'], s
        return found

    # Bind the two monomorphizations by their distinct positions in CachePair.
    pf = fields(owners)
    # The link contains two send drops. Select the one actually named by
    # the section relocation, then require the matching function symbol.
    site_fields = fields(func)
    _, add, text = site_fields[129]
    send_va = text['st_value'] + add + 4
    send, = (s for s in table.iter_symbols() if s['st_value'] == send_va and
             s['st_info']['type'] == 'STT_FUNC' and 'drop_in_place$LT$cache_pair..send..' in s.name)
    syms = {'body': pf[21][2], 'rows': pf[51][2], 'send': send,
            'acquire': function(image, 'cache_pair..acquire..')[0],
            'iterator': function(image, 'IntoIter$LT$cache_pair..CachePair')[0],
            'parent': function(image, 'cache_pair..payload..Parent$GT$')[0],
            'certified': function(image, 'cache_pair..payload..Certified$GT$')[0]}
    for key in (w.PANIC, w.FREE):
        syms[key], = (s for s in table.iter_symbols() if s.name.endswith(key))
    syms['bytes'] = fields(syms['rows'])[31][2]
    require('9drop_slow' in syms['bytes'].name, 'row byte owner')
    addrs = {key: s['st_value'] for key, s in syms.items()}
    require(len(set(addrs.values())) == len(syms) and all('9drop_slow' in syms[k].name
            for k in ('body', 'rows')), 'distinct Arc releases')
    other = target.read('.text', pair['START'], pair['SIZE'])
    px, pc = pair['validate'](ordinary, other, image, target, owners['st_value'], syms, addrs,
                              {k: (t, a, s.name) for k, (t, a, s) in pf.items()})
    pair_proof = dict(start=pair['START'], source_hex=ordinary.hex(), relocations=px, **pc)
    target_addrs = dict(nv.VA, send=CHILD, acquire=0x5a4a380, iterator=0x59d3250)

    def check(left, right, sites):
        require(list(sites) == list(SITES), 'field coverage')
        rows = []
        for off, role in SITES.items():
            kind, addend, s = sites[off]
            if role in ('send','acquire','iterator'):
                require(kind == 4 and s['st_info']['type'] == 'STT_SECTION' and
                        image.elf.get_section(s['st_shndx']).name == '.text' and
                        s['st_value'] + addend + 4 == addrs[role], 'drop section relocation')
                edge = w.Image.operand
            else:
                name = w.RESUME if role == w.RESUME else syms[role].name
                require(kind == (4 if role == w.RESUME else 9) and addend == -4 and
                        s.name == name, 'symbol relocation')
                edge = nv.edge
            a = edge(image, left, va, off, role, addrs)
            b = edge(target, right, START, off, role, target_addrs)
            rows.append(dict(offset=off, width=4, role=role, symbol=s.name or '.text',
                             kind=kind, addend=addend, source_operand=a, target_operand=b,
                             source_destination=addrs.get(role, a),
                             target_destination=target_addrs.get(role, b)))
        result = w.compare(left, right, rows)
        require(result['relocation_qualified'], 'fixed bytes')
        return rows, result

    rows, result = check(source, captured, site_fields)
    for i in range(SIZE):
        for side in (0, 1):
            args = [bytearray(source), bytearray(captured)]
            args[side][i] ^= 1
            try:
                check(*args, site_fields)
            except ValueError:
                continue
            raise ValueError('accepted byte flip')
    for off, (_, addend, sym) in site_fields.items():
        try:
            check(source, captured, {**site_fields, off: (2, addend, sym)})
        except ValueError:
            continue
        raise ValueError('accepted wrong relocation')
    sf, tf = image.frame(va, SIZE), target.frame(START, SIZE)
    require(sf['lsda_bytes'] == tf['lsda_bytes'] and len(sf['lsda_bytes']) == 80, 'LSDA')
    require(sf['cfi'] == tf['cfi'], 'CFI')
    record = dict(start=START, end=START + SIZE, symbol=func.name, source_offset=0,
                  source_body_sha256=sha(source), target_body_sha256=sha(captured),
                  source_frame=sf, target_frame=tf, target_hex=captured.hex(),
                  relocations=rows, **result)
    gaps = {}
    repeats = []
    for key in ('body', 'rows', 'bytes'):
        code, detail = nv.record(image, target, key, syms, relocs)
        for field in ('cfi', 'lsda_bytes'):
            require(detail['source_frame'][field] == detail['target_frame'][field], field)
        repeats.append(dict(detail, source_hex=code.hex()))
    for role in ('send', 'acquire', 'iterator'):
        addr, dest = addrs[role], target_addrs[role]
        f, = target.frames[dest]
        raw = image.read('.text', addr, syms[role]['st_size'])
        node = target.read('.text', dest, f['end'] - dest)
        require(len(raw) != len(node), 'revisit callee')
        gaps[role] = dict(symbol=syms[role].name, source=addr, source_hex=raw.hex(),
                          target_frame=f, target_hex=node.hex(), lengths=[len(raw), len(node)])
    # Which of the two pair drops is actually called by the iterator's pad?
    extra, code = function(image, 'drop_in_place$LT$cache_pair..CachePair$GT$', 103)
    sv, tv = extra['st_value'], 0x5945d90
    native = target.read('.text', tv, 103)
    links = fields(extra)
    names = {21: 'body', 51: 'rows', 85: 'rows', 93: w.RESUME, 99: w.PANIC}
    require(links.keys() == names.keys(), 'long pair fields')
    rows = []
    for off, key in names.items():
        k, a, s = links[off]
        require(k == (4 if key == w.RESUME else 9) and a == -4 and
                s.name == (key if key == w.RESUME else syms[key].name), 'long pair symbol')
        x = nv.edge(image, code, sv, off, key, addrs)
        y = nv.edge(target, native, tv, off, key, target_addrs)
        rows.append(dict(offset=off, width=4, kind=k, addend=a, role=key, symbol=s.name,
                         source_operand=x, target_operand=y))
    match = w.compare(code, native, rows)
    require(match['relocation_qualified'], 'long pair fixed bytes')
    fa, fb = image.frame(sv, 103), target.frame(tv, 103)
    require(all(fa[k] == fb[k] for k in ('cfi','lsda_bytes')), 'long pair unwind')
    it = gaps['iterator']
    k, a, sec = fields(syms['iterator'])[202]
    require(k == 4 and sec['st_info']['type'] == 'STT_SECTION' and
            sec['st_value']+a+4 == owners['st_value'], 'short pair section relocation')
    x = w.dest(bytes.fromhex(it['source_hex']), it['source'], 202)
    y = w.dest(bytes.fromhex(it['target_hex']), it['target_frame']['start'], 205)
    require(x == owners['st_value'] and y == tv and
            bytes.fromhex(it['source_hex'])[201] == bytes.fromhex(it['target_hex'])[204] == 0xe8,
            'iterator cleanup callees')
    it['pair_calls'] = dict(source=x, target=y, source_field=202, target_field=205, addend=a)
    alternate = dict(source=sv, target=tv, source_hex=code.hex(), target_hex=native.hex(),
                     source_frame=fa, target_frame=fb, relocations=rows, **match)
    return source, dict(records=[record], uncredited_pair=pair_proof, uncredited_releases=repeats,
                        alternate_pair=alternate, unequal=gaps)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require((row['start'], row['end']) == (START, START + SIZE) and
            [r['offset'] for r in row['relocations']] == list(SITES), 'drain bounds')
    code, data = (str((HERE / name).relative_to(ROOT)) for name in ('bodies.bin', 'census.json'))
    win = dict(id=WINDOW_PREFIX + '5a49ed0', label='Gossip drain future drop (0x5a49ed0)',
               component='node-runtime', target='node115', start=START, end=START + SIZE,
               target_body_sha256=row['target_body_sha256'],
               source=dict(path=code, offset=0, length=SIZE, encoding='binary',
                           body_sha256=row['source_body_sha256']),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Full #115 FDE, linked STT_FUNC, CFI and exception table',
               evidence=data, relocations=dict(path=data, pointer=['records', 0, 'relocations']))
    return dict(windows=[win], evidence_sha256={code: bodies_sha, data: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = w.TARGET.read_bytes()
    require(sha(data) == w.SHA, 'node #115 digest')
    target = w.Image(data)
    hashes = {}
    for variant in ('direct', 'wider'):
        a, b = (path / variant for path in args.builds)
        require(not a.samefile(b) and a.read_bytes() == b.read_bytes(), 'two builds')
        hashes[variant] = sha(a.read_bytes())
    source, doc = collect(w.Image((args.builds[0] / 'direct').read_bytes()), target)
    _, wider = function(w.Image((args.builds[0] / 'wider').read_bytes()), 'cache_pair..drain_path..drain..')
    fixed = [i for i, (a, b) in enumerate(zip(source, wider, strict=True))
             if a != b and not any(p <= i < p+4 for p in SITES)]
    require(fixed == [40, 124] and all(wider[i] == source[i]+8 for i in fixed), 'wider offsets')
    doc.update(target_sha256=w.SHA, caller=caller(target), linked_sha256=hashes,
               controls=dict(flips=2*SIZE, wrong_kinds=len(SITES), wider_hex=wider.hex()),
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
                       (PAIR, pair['HELPER'], nv.HELPER, PAIR.parent.parent /
                        'RE-012-node115-runtime-high-nv-reject/model/src/lib.rs')})
    print('RE-012 #3927 Linux x86-64 node #115', w.SHA)
    for name, blob in [('census.json', (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode()),
                       ('bodies.bin', source)]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name, sha(blob))
    print('0x5a49ed0', doc['records'][0]['raw_equal_bytes'], 'raw equal, 190 fixed, 9 fields')
    print('Two linked builds agree. Rejected 452 flips, 9 wrong kinds and wider length', len(wider))
    for role, gap in doc['unequal'].items():
        print(role, 'unequal', *gap['lengths'])


if __name__ == '__main__':
    main()

"""RE-005 #3912. Distinguish lookalike serde diagnostics by their data references."""
import json
from pathlib import Path
import runpy
import sys

from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items/RE-005-i3912-vote-fee-json')
C = runpy.run_path(str(BASE/'census.py'))
R, require, digest = C['R'], C['require'], C['digest']
READ, VISIT, ERROR, KEYS = C['READ'], 0x546fda0, 0x4eff950, 0x64a9da0
EXPECTED = ('rates', 'tiers', 'referralDiscount', 'referrerKeep', 'destination',
            'extraDestinationFractions', 'stakeDiscountTiers', 'weighSpotVolumeDouble')
VISITOR = [0x925c40, 0x4553f0, 0x450ec0, 0x4501e0, 0x454020, 0x4530b0,
           0x450bf0, 0x450f40, KEYS, ERROR]
FORMAT = [0x5616320, 0x444c91, 0x4fb3e30, 0x5616320, 0x64dfee0, 0x443106, 0x4fb3e30]


def match(im, a, fn):
    _, body, fields = fn
    require(len(body) == im.ends[a]-a, 'FDE')
    stats = C['compare'](body, im.body(a), [m for m, _ in fields])
    require(stats['relocation_qualified'], 'fixed bytes '+hex(a))
    return len(body), stats['raw_equal_bytes'], stats['non_relocation_bytes']


def roots(im, rel, folder):
    fs, shared, names = C['extract'](folder)
    doc = json.loads((BASE/'census.json').read_bytes())
    require(doc['target_sha256'] == R.SHA, 'reference')
    require(b''.join(fs[names[a]][1] for a in C['SIZES']) == (BASE/'bodies.bin').read_bytes(), 'roots')
    callees, methods = {}, {}
    for row in doc['records']:
        a = row['start']
        name = names[a]
        path, body, refs = fs[name]
        match(im, a, fs[name])
        with path.open('rb') as f:
            obj = ELFFile(f)
            for (m, (k, v)), (mask, sym), old, edge in zip(
                    refs, C['operands'](obj, name), row['relocations'], row['edges'], strict=True):
                dst = edge['destination']
                require(m == mask == old and im.operand(a, m['offset']) == dst, 'binding')
                if k == 'symbol' and v in shared:
                    k, v = shared[v]
                if k in ('bytes', 'table'):
                    require(edge[k] == v and R.refers(im, a, m['offset'], (k, v)), 'constant')
                elif k == 'data':
                    data = C['data_ref'](obj, sym, dst, im, rel, fs)
                    if 'method' in data:
                        require(data['qualified'], 'expected method')
                        methods[data['target']] = data['method']
                else:
                    require(k == 'symbol', 'symbol')
                    if m['kind'] == 9:
                        require(rel[dst] == edge['resolved'], 'GOT')
                        dst = rel[dst]
                    if 'compiled' in edge:
                        require(v in fs and callees.setdefault(dst, v) == v, 'one body per destination')
                    else:
                        require(v in ('_rjem_sdallocx', 'memcpy', '_Unwind_Resume') and
                                (dst == 0x63f0a50 if v == '_Unwind_Resume' else v == edge['symbol']), 'external')
    require(len(callees) == 32 and len(methods) == 2, 'destination count')
    for role, group in [('callee', callees), ('vtable', methods)]:
        for a, name in sorted(group.items()):
            print(role, hex(a), *match(im, a, fs[name]), digest(fs[name][1]), name)
    visit = callees[VISIT]
    require('NewFeeSchedule' in visit and '9visit_str' in visit and
            im.operand(READ, 468) == VISIT and fs[names[READ]][1][467] == 0xe8, 'visitor')
    return fs, visit


def key_array(obj, sym, im, rel):
    sec = obj.get_section(sym['st_shndx'])
    raw = sec.data()
    require(sym['st_value'] == 0 and len(raw) == 128, 'array')
    table = obj.get_section_by_name('.rela'+sec.name)
    syms = obj.get_section(table['sh_link'])
    for i, (key, entry) in enumerate(zip(EXPECTED, table.iter_relocations(), strict=True)):
        off, n = 16*i, len(key)
        require(entry['r_offset'] == off and entry['r_info_type'] == 1 and
                raw[off:off+16] == im.at(KEYS+off, 16) == bytes(8)+n.to_bytes(8, 'little'), 'slice')
        source = syms.get_symbol(entry['r_info_sym'])
        start = source['st_value'] + entry['r_addend']
        value = obj.get_section(source['st_shndx']).data()[start:start+n]
        require(value == key.encode() == im.at(rel[KEYS+off], n), 'field')
        print(hex(KEYS+off), hex(rel[KEYS+off]), n, key)


def path(im, rel, fs, name, a, destinations):
    p, body, refs = fs[name]
    masks = [m for m, _ in refs]
    print(hex(a), hex(im.ends[a]), *match(im, a, fs[name]), 'fields', len(masks), digest(body))
    with p.open('rb') as f:
        obj = ELFFile(f)
        for (m, (kind, value)), (mask, sym), dst in zip(
                refs, C['operands'](obj, name), destinations, strict=True):
            o = m['offset']
            k = 4 if dst in (ERROR, 0x4fb3e30) else 9 if dst == 0x64dfee0 else 2
            require(m == mask == dict(offset=o, kind=k, width=4, addend=-4) and
                    body[o:o+4] == bytes(4) and im.operand(a, o) == dst, 'relocation')
            if dst == KEYS:
                require(kind == 'data', 'field array')
                key_array(obj, sym, im, rel)
            elif dst == 0x925c40:
                require(kind == 'table' and R.refers(im, a, o, (kind, value)), 'dispatch')
            elif kind == 'bytes' and a == VISIT:
                require(body[o-4:o] in (b'\x66\x0f\x74\x05', b'\x66\x0f\x74\x0d') and
                        bytes.fromhex(value)[:16] == im.at(dst, 16), 'pcmpeqb')
                value = value[:32]
            elif dst in (0x444c91, 0x443106):
                require(kind == 'bytes' and bytes.fromhex(value).startswith(b'\x0funknown field ') and
                        R.refers(im, a, o, (kind, value)), 'diagnostic')
            else:
                role = {ERROR: '13unknown_field', 0x5616320: 'Display', 0x4fb3e30: '6custom',
                        0x64dfee0: 'OneOf'}[dst]
                require(kind == 'symbol' and role in value, 'role')
                if dst == 0x64dfee0:
                    require(rel[dst] == 0x5c4f1a0, 'OneOf')
            print(o, k, hex(dst), value)
    C['controls'](dict(start=a, relocations=masks, edges=[dict(destination=d) for d in destinations]), im, body)
    C['frame'].unwind(im, p, name, a)
    return body


def check(im, rel, folder):
    fs, visit = roots(im, rel, folder/'field')
    first = path(im, rel, fs, visit, VISIT, VISITOR)
    error = fs[visit][2][-1][1][1]
    second = path(im, rel, fs, error, ERROR, FORMAT)
    control, _, _ = C['extract'](folder/'both')
    for role in ('13unknown_field', '15unknown_variant'):
        n, = [n for n in control if role in n]
        _, body, refs = control[n]
        require(body == second and [m for m, _ in refs] == [m for m, _ in fs[error][2]], 'lookalike')
        values = [(m['offset'], v) for m, (kind, v) in refs if kind == 'bytes']
        require([o for o, _ in values] == [44, 120], 'format operands')
        hits = [R.refers(im, ERROR, o, ('bytes', v)) for o, v in values]
        require(hits == [role == '13unknown_field']*2, 'role control')
        print(role, *match(im, ERROR, control[n]), hits, values)
    return first+second


if __name__ == '__main__':
    a, b, prior = map(Path, sys.argv[1:])
    require(a.resolve() != b.resolve(), 'distinct builds')
    im, rel = R.Image(R.NODE.read_bytes()), C['dynamic']()
    print('Linux x86-64 node #115', R.SHA)
    old, _, names = C['extract'](prior/'full')
    m, (k, v) = next(ref for ref in old[names[READ]][2] if ref[0]['offset'] == 468)
    require(k == 'symbol' and '9visit_str' in v and len(old[v][1]) == 402, 'argument promotion')
    print('original ten-unit visitor 402 vs 417', digest(old[v][1]))
    first = check(im, rel, a)
    require(first == check(im, rel, b), 'repeat')
    print('visitor and diagnostic', len(first), digest(first))

"""RE-001 #3906. Compare all distinct vote row instances, including cleanup edges."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import bisect
import json
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-008-alt-vote-trackers'
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-precompile-map-27fb8e0'))
from replay import c, edge, fde_extents, sha, unwind
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
from compare import imports, RESUME
from levels import lea

LO, HI = 0x27c7750, 0x28182e0
FIXED = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
         0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0}
LITERALS = {0x5f7454: b'duplicate key', 0x5f6f21: b'NoVoter', 0x5ff785: b'AbciDigest'}


def i32(data, off):
    return struct.unpack_from('<i', data, off)[0]


def callers(t, starts):
    # Scan .text for a rel32 candidate, then check the instruction boundary
    # by decoding from the containing FDE. Only direct calls are witnesses.
    text, offset, size, _ = t.sec['.text']
    result = defaultdict(list)
    ordered = sorted(t.fde)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for m in re.finditer(b'\xe8', t.raw[offset:offset+size-4]):
        site = text + m.start()
        dst = site + 5 + i32(t.raw, offset+m.start()+1)
        if dst not in starts:
            continue
        a = ordered[bisect.bisect_right(ordered, site)-1]
        if t.fde[a] >= site+5 and any(p == site and n == 5 and op == 'call'
                                     for p, n, op, _ in decoder.disasm_lite(t.read(a, site+5-a), a)):
            edge(t, a, site, dst)
            result[dst].append([hex(a), hex(site)])
    return result


def check_cie(t, o, f, frame):
    [(sec, pos)] = [(i, x) for i, s in enumerate(o.sections) if s.name == '.eh_frame'
                    for x, (k, sym, add) in o.relocs[i].items()
                    if k == 2 and sym['st_shndx'] == f[3] and add == f[4]]
    data = o.bytes(sec)
    start = pos-4-i32(data, pos-4)
    src = data[start:start+4+i32(data, start)]
    addr = frame['cie']
    dst = t.read(addr, len(src))
    k, sym, add = o.relocs[sec][start+19]
    if not ((k, sym.name, add) == (2, 'DW.ref.rust_eh_personality', 0)):
        raise AssertionError()
    if not (src[:19] == dst[:19] and src[23:] == dst[23:]):
        raise AssertionError()
    if not (addr+19+i32(dst, 19) == 0x64efa28 and t.rel[0x64efa28] == 0x5cad7b0):
        raise AssertionError()
    a = frame['fde']
    if not (a+8+i32(t.read(a, 21), 8) == frame['start']):
        raise AssertionError()
    if not (a+17+i32(t.read(a, 21), 17) == frame['lsda']):
        raise AssertionError()
    return dst.hex()


def key_path(t):
    for a, site, dst in [
        (0x1b76a80, 0x1b76bb5, 0x278a360),
        (0x1b76a80, 0x1b76c63, 0x27d25c0),
        (0x1b76a80, 0x1b76f78, 0x27de2f0),
        (0x278a360, 0x278a476, 0x1a62250),
        (0x278a360, 0x278a4aa, 0x1b5f110),
        (0x278a360, 0x278a612, 0x2da0390),
        (0x27d25c0, 0x27d26c5, 0x190b2c0),
        (0x27d25c0, 0x27d283e, 0x2da0390),
        (0x27de2f0, 0x27de559, 0x2da0390),
        (0x190b2c0, 0x190b487, 0x1a62250),
        (0x190b2c0, 0x190b68a, 0x1b5f110),
    ]:
        edge(t, a, site, dst)
        print(hex(a), hex(site), 'calls', hex(dst))
    for a, site, desc, label in [
        (0x1a62250, 0x1a638cd, 0x641d080, b'struct UserAndNonce with 2 elements'),
        (0x1b5f110, 0x1b602ba, 0x641f8b0, b'struct UniqueKeyState with 2 elements'),
    ]:
        if not (a <= site < t.fde[a] and lea(t, site) == desc):
            raise AssertionError()
        if not (t.read(t.rel[desc], len(label)) == label):
            raise AssertionError()
        print(hex(a), hex(site), hex(desc), hex(t.rel[desc]), label)
    for site, tag in [(0x1a63c5f, b'u'), (0x1a63c68, b'n'), (0x1b6068c, b'vts'), (0x1b60755, b'qst')]:
        if not (t.read(lea(t, site), len(tag)) == tag):
            raise AssertionError()
        print(hex(site), hex(lea(t, site)), tag)


def value_path(t):
    # Independent map and sequence entry points agree on the value reader.
    for a, site, dst in [
        (0x1a6bdc0, 0x1a6bef5, 0x27bd5e0),
        (0x1a6bdc0, 0x1a6bfa3, 0x2803180),
        (0x1a6bdc0, 0x1a6c2b8, 0x27dc4a0),
        (0x27bd5e0, 0x27bd6d5, 0x1adafa0),
        (0x27bd5e0, 0x27bd6ef, 0x1c2a830),
        (0x2803180, 0x2803261, 0x1924490),
        (0x1924490, 0x192465e, 0x1adafa0),
        (0x1924490, 0x1924683, 0x1c2a830),
        (0x2803180, 0x280333f, 0x2da8cc0),
        (0x27dc4a0, 0x27dc67e, 0x2da8cc0),
        (0x1c2a830, 0x1c2aa3a, 0x1b07aa0),
        (0x1c2a830, 0x1c2ab0e, 0x1b39270),
        (0x1b07aa0, 0x1b07bd5, 0x27c8a90),
        (0x1b07aa0, 0x1b07c83, 0x27ebcd0),
        (0x1b07aa0, 0x1b07f98, 0x27e3610),
        (0x1b39270, 0x1b393a5, 0x279ec10),
        (0x279ec10, 0x279ed07, 0x17bf4a0),
        (0x279ec10, 0x279ed4f, 0x17db330),
        (0x17bf4a0, 0x17bf50d, 0x1a03ff0),
        (0x17bf4a0, 0x17bf7bf, 0x17f9100),
    ]:
        edge(t, a, site, dst)
        print(hex(a), hex(site), 'calls', hex(dst))
    for site, desc, label in [
        (0x1c2af04, 0x641f830, b'struct ValueState with 2 elements'),
        (0x17db5f0, 0x641cec0, b'tuple struct Time with 1 element'),
    ]:
        if not (lea(t, site) == desc and t.read(t.rel[desc], len(label)) == label):
            raise AssertionError()
        print(hex(site), hex(desc), hex(t.rel[desc]), label)
    if not (t.read(lea(t, 0x27c8ae9), 7) == b'NoVoter'):
        raise AssertionError()
    for site in (0x17bf4f5, 0x17bf7a4):
        if not (t.read(site, 9) == bytes.fromhex('48c744245014000000')):
            raise AssertionError()
        print(hex(site), 'mov [rsp+0x50], 20')
    if not (lea(t, 0x17f9224) == 0x64366f0 and t.rel[0x64366f0+24] == 0x26a1990):
        raise AssertionError()
    if not (lea(t, 0x26a19ac) == 0x43e1d1 and b'hex string or byte' in t.read(0x43e1d1, 48)):
        raise AssertionError()
    print('NoVoter at', hex(lea(t, 0x27c8ae9)), 'hex/bytes method', hex(t.rel[0x64366f0+24]))


def resolve(o, sym, public):
    section = sym['st_shndx']
    if not isinstance(section, int):
        return public[sym.name]
    [fn] = [f for f in o.funcs if f[3] == section and f[4] == sym['st_value']]
    return o, fn


def helper(t, obj, f, dst):
    n = t.fde[dst]-dst
    code = t.read(dst, n)
    info = dict(source=sha(f[1]), target=sha(code), compiled=len(f[1]), linked=n)
    if len(f[1]) != n:
        return dict(info, status='length')
    result = c.byte_progress.compare(f[1], code, c.rows_for(f))
    good = result['relocation_qualified'] or result['raw_equal']
    info.update(raw=result['raw_equal_bytes'], fields=len(f[2]),
                outside=result['equal_non_relocation_bytes'],
                differences=result['non_relocation_difference_offsets'][:12])
    bad = []
    if good:
        counts, bad, _ = c.operand_check(t, obj, f, dst)
        info.update(operands=dict(counts), bad=bad)
    return dict(info, status='code' if not good else 'operands' if bad else 'qualified')


def destinations(a, body, rel):
    return [a+x+4+i32(body, x) for x, _, _, _ in rel]


def compare(t, a, o, f, public, helpers, data):
    raw = t.read(a, len(f[1]))
    dest = destinations(a, raw, f[2])
    rows = []
    for (x, k, sym, add), dst in zip(f[2], dest, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        field = dict(offset=x, kind=k, disp=i32(raw, x), destination=hex(dst))
        if k == 2:
            owner, symbol = (o, sym) if o.referent(sym, 0) else data[sym.name]
            sec, pos, _ = owner.referent(symbol, 0)
            if dst == 0x642e2b8:
                src = owner.bytes(sec)[pos:pos+24]
                if not (src[16:] == t.read(dst+16, 8) == struct.pack('<II', 1096, 17)):
                    raise AssertionError()
                if not (t.read(t.rel[dst], 64).endswith(b'serde_core/src/de/value.rs')):
                    raise AssertionError()
                kind, path, delta = owner.relocs[sec][pos]
                if not (kind == 1):
                    raise AssertionError()
                parent, file = (owner, path) if owner.referent(path, 0) else data[path.name]
                i, j, _ = parent.referent(file, delta)
                length = int.from_bytes(src[8:16], 'little')
                if not (parent.bytes(i)[j:j+length].endswith(b'serde_core-1.0.229/src/de/value.rs')):
                    raise AssertionError()
                field['location'] = 'value.rs:1096:17'
            else:
                literal = LITERALS[dst]
                if not (t.read(dst, len(literal)) == literal == owner.bytes(sec)[pos:pos+len(literal)]):
                    raise AssertionError()
                field['literal'] = literal.decode()
        elif dst == RESUME:
            if not (k == 4 and sym.name == '_Unwind_Resume'):
                raise AssertionError()
            field['symbol'] = sym.name
        elif dst in FIXED:
            if not (k == 9 and t.rel[dst] == FIXED[dst] and FIXED[dst] in t.fde):
                raise AssertionError()
            suffix = {0x64df480: '_rjem_malloc', 0x64df498: 'handle_error',
                      0x64df4a0: '_rjem_sdallocx', 0x64df4c0: 'panic_in_cleanup',
                      0x64df520: 'panic_const_add_overflow'}
            if not (sym.name.endswith(suffix[dst])):
                raise AssertionError()
            field.update(symbol=sym.name, pointee=hex(t.rel[dst]))
        else:
            if k == 9:
                dst = t.rel[dst]
                field['pointee'] = hex(dst)
            if not (dst in t.fde):
                raise AssertionError()
            owner, fn = resolve(o, sym, public)
            key = hex(dst) + '/' + fn[0]
            if key not in helpers:
                helpers[key] = helper(t, owner, fn, dst)
            field['helper'] = key
        rows.append(field)
    return rows


def run(deps):
    t = c.Target()
    print('node115', c.SHA, 'Capstone', capstone.__version__)
    imports(t)
    key_path(t)
    value_path(t)
    old = json.loads((BASE / 'census.json').read_bytes())
    if not (old['target_sha256'] == c.SHA):
        raise AssertionError()
    selected = [w for w in old['windows'] if LO <= w['start'] < HI]
    if not (len(selected) == 56):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    refs = callers(t, {w['start'] for w in selected})
    index = defaultdict(list)
    public, data = {}, {}
    for path in c.objects(deps, 'alt_state_decode'):
        obj = c.Obj(path)
        exported = {s.name for s in obj.st.iter_symbols() if s["st_info"]["bind"] != "STB_LOCAL"}
        for sym in obj.st.iter_symbols():
            if sym.name in exported and isinstance(sym['st_shndx'], int) and sym['st_info']['type'] == 'STT_OBJECT':
                data[sym.name] = obj, sym
        for f in obj.funcs:
            if '4Rows' in f[0] and 'visit_' in f[0]:
                index[sha(f[1])].append((obj, f))
            if f[0] not in exported:
                continue
            if f[0] in public:
                if not (public[f[0]][1][1] == f[1]):
                    raise AssertionError()
            public[f[0]] = (obj, f)
    helpers, records = {}, {}
    totals = Counter()
    for w in selected:
        a, end = w['start'], w['end']
        if not (frames[a]['end'] == end == t.fde[a] and refs[a]):
            raise AssertionError()
        code = t.read(a, end-a)
        if not (sha(code) == w['target_body_sha256']):
            raise AssertionError()
        variants = []
        checks = []
        for obj, f in sorted(index[w['body_sha256']], key=lambda pair: pair[1][0]):
            name = c.demangle([f[0]])[0]
            if not ('::Rows<' in name and len(f[1]) == end-a):
                raise AssertionError()
            rel = c.rows_for(f)
            if not ([{k: r[k] for k in ('offset', 'type', 'addend')} for r in rel] == w['relocations']):
                raise AssertionError()
            result = c.byte_progress.compare(f[1], code, rel)
            if not (result['relocation_qualified'] and result['raw_equal_bytes'] == w['raw_equal_bytes']):
                raise AssertionError()
            if not (not c.operand_check(t, obj, f, a)[1]):
                raise AssertionError()
            eh = unwind(t, obj, f, frames[a])
            eh['cie_hex'] = check_cie(t, obj, f, frames[a])
            fields = compare(t, a, obj, f, public, helpers, data)
            good = [r['offset'] for r in fields if 'helper' in r and helpers[r['helper']]['status'] == 'qualified']
            variants.append(dict(symbol=name, prior=name.startswith(w['symbol']), fields=fields, equal_sites=good))
        if not (sum(v['prior'] for v in variants) == 1):
            raise AssertionError(hex(a))
        if not (all(e['lsda_hex'] == eh['lsda_hex'] and e['cfi_hex'] == eh['cfi_hex'] for e in checks)):
            raise AssertionError()
        for delta in (-1, 1):
            if not (not c.byte_progress.compare(f[1], t.read(a+delta, end-a), rel)['relocation_qualified']):
                raise AssertionError()
        flip = bytearray(code)
        flip[0] ^= 1
        if not (not c.byte_progress.compare(f[1], flip, rel)['relocation_qualified']):
            raise AssertionError()
        for j, r in enumerate(rel):
            flip = bytearray(code)
            flip[r['offset']] ^= 1
            if not (c.byte_progress.compare(f[1], flip, rel)['relocation_qualified']):
                raise AssertionError()
            if not (destinations(a, flip, f[2])[j] != int(fields[j]['destination'], 16)):
                raise AssertionError()
        # The LSDA recorded by unwind comes from the object's own relocated section.
        table = bytes.fromhex(eh['lsda_hex'])
        if not (table and table != t.read(frames[a]['lsda']+1, len(table))):
            raise AssertionError()
        totals.update(bytes=len(code), raw=result['raw_equal_bytes'], outside=result['equal_non_relocation_bytes'],
                      fields=len(rel), lsda=len(table), candidates=len(variants), calls=len(refs[a]))
        records[hex(a)] = dict(end=hex(end), target=sha(code), source=sha(f[1]), callers=refs[a],
                               unwind=eh, variants=variants)
        print(hex(a), hex(end), 'calls', *refs[a], 'LSDA', len(table), 'equal helper sites',
              *(str(len(v['equal_sites'])) + ('*' if v['prior'] else '') for v in variants))
    for start, expected in [('0x27d25c0', {0x190b2c0, 0x2325700, 0x277c050}),
                            ('0x27de2f0', {0x2325700, 0x277c050})]:
        vs = records[start]['variants']
        [prior] = [v for v in vs if v['prior']]
        [nonce] = [v for v in vs if 'Rows<alt_state_decode::UserNonce,' in v['symbol']]
        if not ('Rows<alt_state_decode::Hash32,' in prior['symbol']):
            raise AssertionError()
        if not (set(prior['equal_sites']) < set(nonce['equal_sites'])):
            raise AssertionError()
        gains = set(nonce['equal_sites']) - set(prior['equal_sites'])
        if not ({int(r['destination'], 16) for r in nonce['fields'] if r['offset'] in gains} == expected):
            raise AssertionError()
        for variant in (prior, nonce):
            [builder] = [helpers[r['helper']] for r in variant['fields'] if r['destination'] == '0x2da0390']
            if not (builder['status'] == 'length'):
                raise AssertionError()
        print(start, 'UserNonce gains', *map(hex, sorted(expected)), 'builder still open')
    for start in ('0x27dc4a0', '0x2803180'):
        vs = records[start]['variants']
        [timed] = [v for v in vs if 'NoVoter, alt_state_decode::Time>' in v['symbol']]
        for v in vs:
            [cleanup] = [helpers[r['helper']] for r in v['fields'] if r['destination'] == '0x277a9b0']
            if not ((cleanup['status'] == 'qualified') == (v == timed)):
                raise AssertionError()
        print(start, 'only Time model matches pair cleanup 0x277a9b0')
    print('totals', dict(totals), 'distinct sources', len({r['source'] for r in records.values()}))
    print('unique helper address/symbol pairs', dict(Counter(h['status'] for h in helpers.values())))
    print('rejected both text shifts, one code flip and LSDA shift per FDE, every field redirect')
    return dict(target=c.SHA, visitors=records, helpers=helpers)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    data = (json.dumps(run(args.deps), sort_keys=True, separators=(',', ':'))+'\n').encode()
    print('comparison.json', sha(data))
    output = HERE / 'comparison.json'
    if args.write:
        output.write_bytes(data)
    else:
        if not (output.read_bytes() == data):
            raise AssertionError()

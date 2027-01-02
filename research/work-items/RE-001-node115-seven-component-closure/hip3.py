"""Follow the compiler's two symbol edges from Hip3Schema into Hip3Deployer."""
from pathlib import Path
import hashlib
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as base

CHAINS = [(0x1af49d0, 0x1af63d2, 0x2bc3310, 0x60d390, 0x17bf880),
          (0x339a0a0, 0x339bab5, 0x449fd20, 0x7d29d4, 0x2f59670),
          (0x49bca60, 0x49be462, 0x549e040, 0x929cbf, 0x47b46f0)]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def functions(folder):
    out = {}
    for p in base.objects(folder, 'alt_state_decode'):
        data = p.read_bytes()
        if b'Hip3Deployer' not in data and b'Hip3Schema' not in data:
            continue
        obj = base.Obj(p)
        for f in obj.funcs:
            if 'Hip3Deployer' in f[0] or 'Hip3Schema' in f[0]:
                out[f[0]] = (obj, f)
    return out


def resolve(target, pos):
    return pos + 4 + struct.unpack('<i', target.read(pos, 4))[0]


def compare(t, start, pair):
    obj, fn = pair
    symbol, src = fn[:2]
    body = t.read(start, t.fde[start] - start)
    info = dict(start=hex(start), end=hex(t.fde[start]), target_sha256=sha(body),
                symbol=base.demangle([symbol])[0], length=len(src), source_sha256=sha(src))
    if len(src) != len(body):
        info.update(result='extent mismatch', source_prefix=src[:24].hex(), target_prefix=body[:24].hex())
        return info
    relocations = base.rows_for(fn)
    check = base.byte_progress.compare(src, body, relocations)
    counts, bad, text = base.operand_check(t, obj, fn, start)
    info.update(result='qualified' if check['relocation_qualified'] and not bad else 'different',
                raw_equal_bytes=check['raw_equal_bytes'], relocation_bytes=check['relocation_bytes'],
                different_unmasked=check['non_relocation_difference_offsets'], operands=dict(counts), bad=bad)
    if len(src) == 17:
        if not ([(x, k, ad) for x, k, s, ad in fn[2]] == [(3, 2, -4), (13, 4, -4)]):
            raise AssertionError()
        if not (b'Hip3Deployer' in text and body[8:12] == (12).to_bytes(4, 'little')):
            raise AssertionError()
        info.update(source=src.hex(), target=body.hex(), relocations=relocations)
        if not (not base.byte_progress.compare(src, body, [])['raw_equal']):
            raise AssertionError()
        for i in range(17):
            corrupt = bytearray(body)
            corrupt[i] ^= 1
            if not (base.byte_progress.compare(src, corrupt, relocations)['relocation_qualified'] == (
                3 <= i < 7 or 13 <= i < 17)):
                raise AssertionError()
        if not (not base.byte_progress.compare(src, t.read(start + 1, 17), relocations)['relocation_qualified']):
            raise AssertionError()
    return info


def run(t, folder, chains):
    funcs = functions(folder)
    rows = []
    for a, site, f, literal, helper in chains:
        if not (t.read(site, 1) == b'\xe8' and resolve(t, site + 1) == f):
            raise AssertionError()
        if not (t.fde[f] == f + 17 and t.read(f + 12, 1) == b'\xe9'):
            raise AssertionError()
        if not (resolve(t, f + 3) == literal and t.read(literal, 12) == b'Hip3Deployer'):
            raise AssertionError()
        if not (resolve(t, f + 13) == helper and helper in t.fde):
            raise AssertionError()
        if not (t.read(literal + 1, 12) != b'Hip3Deployer' and helper + 1 not in t.fde):
            raise AssertionError()
        (caller,) = [v for k, v in funcs.items() if 'Hip3Schema' in k and
                     'any_inner' in k and len(v[1][1]) > 10000]
        (edge, symbol) = next((x, s.name) for x, k, s, ad in caller[1][2]
                              if k == 4 and ad == -4 and 'Hip3Deployer' in s.name
                              and s.name in funcs and len(funcs[s.name][1][1]) == 17)
        if a != 0x339a0a0:
            if not (edge == site + 1 - a):
                raise AssertionError()
        reader = funcs[symbol]
        callee = funcs[reader[1][2][1][2].name]
        r = dict(site=hex(site), literal=hex(literal), caller=compare(t, a, caller),
                 reader=compare(t, f, reader), helper=compare(t, helper, callee))
        r['compiled_call_operand_offset'] = edge
        if not (r['reader']['result'] == 'qualified'):
            raise AssertionError()
        if a == 0x339a0a0:
            packet = HERE.parent / 'RE-007-node115-dex-registry-identity-batch-12'
            old = json.loads((packet / 'census.json').read_text())
            (w,) = [w for w in old['windows'] if w['start'] == a]
            old_body = (packet / 'bodies.bin').read_bytes()[w['offset']:w['offset'] + w['end'] - a]
            if not (sha(old_body) == w['body_sha256'] and w['end'] == t.fde[a]):
                raise AssertionError()
            if not (dict(offset=site + 1 - a, type=4, addend=-4) in w['relocations']):
                raise AssertionError()
            check = base.byte_progress.compare(old_body, t.read(a, len(old_body)), w['relocations'])
            if not (check['relocation_qualified']):
                raise AssertionError()
            r['archived_caller'] = dict(length=len(old_body), raw_equal_bytes=check['raw_equal_bytes'],
                                        source_sha256=sha(old_body), result='qualified')
        else:
            if not (r['caller']['result'] == 'qualified'):
                raise AssertionError()
        if not ('Hip3Deployer as ' in r['reader']['symbol']):
            raise AssertionError()
        if not ('deserialize_newtype_struct' in r['helper']['symbol']):
            raise AssertionError()
        rows.append(r)
    return rows


if __name__ == '__main__':
    t = base.Target()
    roots = [base.ROOT / 'work' / ('hip3-' + label) / 'release/deps' for label in ('a', 'b', '12')]
    rows = run(t, roots[0], CHAINS[::2])
    if not (rows == run(t, roots[1], CHAINS[::2])):
        raise AssertionError()
    print('batch 9 matched both runs', flush=True)
    rows.extend(run(t, roots[2], CHAINS[1:2]))
    doc = json.dumps(dict(sha256=base.SHA, comparisons=rows), sort_keys=True, indent=2) + '\n'
    path = HERE / 'hip3.json'
    if '--write' in sys.argv:
        path.write_text(doc)
    if not (path.read_text() == doc):
        raise AssertionError()
    for row in rows:
        print(row['reader']['start'], row['reader']['result'], row['helper']['length'], row['helper']['result'])

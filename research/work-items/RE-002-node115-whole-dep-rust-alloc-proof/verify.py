"""Offline contextual call prediction for the rust-alloc registry shards."""
import collections
import contextlib
import hashlib
import io
import sys
import itertools
import json
import re
import struct
import subprocess
from functools import lru_cache
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = 'b7afab26968638c5f50e58fd5f8796fe725a398a'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = Path('artifacts/node/115/hl-node')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.skipdata = True


def digest(b):
    return hashlib.sha256(b).hexdigest()


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def registry():
    rows = []
    paths = subprocess.check_output(['git', 'grep', '-l', 'rust-alloc', BASE, '--',
                                     'research/byte-windows/*.json'], text=True)
    for path in paths.splitlines():
        data = subprocess.check_output(['git', 'show', path])
        for x in json.loads(data)['windows']:
            if x.get('dependency') == 'rust-alloc':
                x['donor'] = '/dep-rust-alloc-' in path
                rows.append(x)
    rows.sort(key=lambda x: x['start'])
    end = 0
    for x in rows:
        check(x['dependency'] == 'rust-alloc' and x['start'] >= end, x['id'])
        end = x['end']
    queries = [x for x in rows if x['source']['body_sha256'] != x['target_body_sha256']]
    key = lambda x: x['relocations']['path']
    for path, group in itertools.groupby(sorted(queries, key=key), key):
        data = json.loads(Path(path).read_bytes())
        for x in group:
            r = data
            for k in x['relocations']['pointer']:
                r = r[k]
            x['fields'] = {t['offset']: t.get('kind', t.get('type')) for t in r
                           if t['addend'] == -4 and t.get('width', 4) == 4}
    return rows


@lru_cache(12)
def read(path, enc):
    b = Path(path).read_bytes()
    return b if enc == 'binary' else bytes.fromhex(b.decode())


def source(x):
    s = x['source']
    i = s['offset']
    b = read(s['path'], s['encoding'])[i:i + x['end'] - x['start']]
    check(digest(b) == s['body_sha256'], x['id'])
    return b


def sites(b):
    # Keep register assignments and constants. Canonicalize only control
    # destinations and RIP-relative operands in the neighboring instructions.
    ins = list(MD.disasm_lite(b, 0))
    if not ins or sum(i[1] for i in ins) != len(b) or any(i[2] == '.byte' for i in ins):
        return
    keys = []
    for _, _, m, op in ins:
        if m.startswith('j') or m == 'call':
            op = re.sub(r'^0x[0-9a-f]+$', '@', op)
        keys.append((m, re.sub(r'\[rip[^\]]*\]', '[rip]', op)))
    for j, (p, n, m, _) in enumerate(ins):
        if m not in ('call', 'jmp'):
            continue
        if n == 6 and b[p:p+2] in (b'\xff\x15', b'\xff\x25'):
            kind = 9
        elif n == 5 and b[p] in (232, 233):
            kind = 4
        else:
            continue
        o = p + n - 4
        yield o, kind, [(kind, min(j, left), tuple(keys[max(0, j-left):j+right+1]))
                        for left, right in ((3, 3), (3, 1), (1, 3), (2, 2))]


def fdes(elf):
    frame = elf.get_section_by_name('.eh_frame')
    data = frame.data()
    result = {}
    for row in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
        a, z, _, section, f, c, *_ = row.split('\t')
        if section != '.text':
            continue
        f = int(f, 16)
        length, back, rel, size = struct.unpack_from('<IIiI', data, f-frame['sh_addr'])
        start = f + 8 + rel
        check(length >= 12 and f+4-back == int(c, 16) and start == int(a, 16)
              and start+size == int(z, 16), a)
        result[start] = start+size
    return result


def main():
    check(digest(NODE.read_bytes()) == SHA, 'node digest')
    elf = ELFFile(NODE.open('rb'))
    text = elf.get_section_by_name('.text')
    code = text.data()
    base = text['sh_addr']
    frames = fdes(elf)
    rows = registry()
    print('RE-002 #115', SHA, 'base', BASE)
    print('rows', len(rows))
    votes = collections.defaultdict(dict)
    queries = []
    for x in rows:
        a = x['start']
        if frames.get(a) != x['end']:
            continue
        if 'fields' in x:
            queries.append(x)
            continue
        if not x['donor'] or 'peer' in x['source']['path']:
            continue
        b = source(x)
        check(b == code[a-base:x['end']-base], x['id'])
        for o, kind, keys in sites(b):
            dest = a + o + 4 + struct.unpack_from('<i', b, o)[0]
            for key in keys:
                votes[key].setdefault(dest, set()).add(a)

    plans = []
    for x in queries:
        b = source(x)
        fields = []
        for o, kind, keys in sites(b):
            if x['fields'].get(o) != kind or b[o:o+4] != bytes(4):
                continue
            for key in keys:
                v = votes.get(key, {})
                if len(v) == 1:
                    dest, witnesses = next(iter(v.items()))
                    if len(witnesses) >= 2:
                        fields.append((o, kind, dest, sorted(witnesses)[:2]))
                        break
        if fields:
            plans.append((x, b, fields))
    print('queries', len(queries), 'plans', len(plans))
    got = bindings(elf, code, base, frames)
    counts = collections.Counter()
    misses = collections.Counter()
    controls = 0
    details = []
    full = gain = size = 0
    for x, b, fields in plans:
        a = x['start']
        target = code[a-base:x['end']-base]
        check(digest(target) == x['target_body_sha256'], x['id'])
        pred = bytearray(b)
        for o, kind, d, w in fields:
            struct.pack_into('<i', pred, o, d-a-o-4)
            actual = a+o+4+struct.unpack_from('<i', target, o)[0]
            if kind == 9:
                check(d in got and actual in got, 'GOT reference')
            counts[d, d == actual] += 1
            if d != actual:
                misses[d, actual] += 1
            details.append([a, o, kind, d, w, actual])
        if pred != target:
            continue
        check(all(d == a+o+4+struct.unpack_from('<i', target, o)[0]
                  for o, _, d, _ in fields), 'call field')
        ins = list(MD.disasm_lite(pred, a))
        starts = {p for p, *_ in ins}
        for p, n, m, op in ins:
            if m.startswith('j') and op.startswith('0x'):
                dest = int(op, 16)
                check(dest in (starts if a <= dest < x['end'] else frames), hex(p))
        for o, *_ in fields:
            bad = bytearray(target)
            bad[o] ^= 1
            controls += 1
            check(bad != pred, 'corruption passed')
        full += 1
        size += len(b)
        delta = sum(u != v for u, v in zip(b, target))
        gain += delta
        print('candidate', x['id'], hex(a), len(b), delta, json.dumps(fields, separators=(',', ':')))

    for d in sorted({p for p, _ in counts}):
        print('predicted', hex(d), got.get(d, 'direct'), counts[d, True], counts[d, False])
    for (d, actual), n in sorted(misses.items()):
        print('miss', hex(d), hex(actual), n)
    raw = json.dumps(details, separators=(',', ':')).encode()
    print('field trace', digest(raw), 'exact', len(details)-sum(misses.values()),
          'miss', sum(misses.values()))
    print('complete', full, 'bytes', size, 'gain', gain, controls, 'one-bit controls rejected')
    if '--trace' in sys.argv:
        Path('work/whole-alloc-fields.json').write_bytes(raw)


def bindings(elf, code, base, frames):
    dyn = elf.get_section_by_name('.dynsym')
    got = {}
    for name in ('.rela.dyn', '.rela.plt'):
        for p, info, add in struct.iter_unpack('<QQq', elf.get_section_by_name(name).data()):
            if info == 8:
                got[p] = hex(add)
            elif info & 0xffffffff in (6, 7):
                got[p] = dyn.get_symbol(info >> 32).name
    plt = elf.get_section_by_name('.plt')
    p = 0x63f0a50
    stub = plt.data()[p-plt['sh_addr']:][:6]
    check(stub[:2] == b'\xff\x25' and got[p+6+struct.unpack_from('<i', stub, 2)[0]]
          == '_Unwind_Resume', 'PLT')
    work = HERE.parent
    def load(packet, file):
        return json.loads((work / ('RE-002-' + packet) / file).read_bytes())
    prov = load('build-provenance', 'provenance-115.json')
    vendor = load('node115-vendor-inventory', 'inventory.json')
    check(prov['sha256'] == vendor['target']['sha256'] == SHA, 'packet target')
    commit = next(f['value'] for f in prov['facts'] if f['key'] == 'rustc.commit_path')
    check(commit == '59807616e1fa2540724bfbac14d7976d7e4a3860' and
          b'/rustc/'+commit.encode()+b'/library/alloc/' in NODE.read_bytes() and
          vendor['rustc'].encode() in elf.get_section_by_name('.comment').data(), 'pin')
    print('vendor/fork alloc directories', [x['directory'] for x in
          vendor['vendored'] + vendor['forks'] if 'alloc' in x['directory']])
    jem = load('node115-jemalloc-source-link', 'linked-comparison.json')
    check(jem['target_sha256'] == SHA, 'jemalloc')
    def verify_native(mapping):
        for slot, symbol in [(0x64df480, '_rjem_malloc'), (0x64df4a0, '_rjem_sdallocx'),
                             (0x64df588, '_rjem_realloc'), (0x64df590, '_rjem_mallocx')]:
            r, = [r for r in jem['records'] if r['builds'][0]['symbol'] == symbol]
            a = r['start']
            check(mapping[slot] == hex(a) and frames[a] == r['end'] and
                  digest(code[a-base:r['end']-base]) == r['sha256'], symbol)
            print(symbol, hex(slot), hex(a), r['sha256'])
    verify_native(got)
    corrupt = got.copy()
    corrupt[0x64df480] = got[0x64df4a0]
    try:
        verify_native(corrupt)
    except ValueError as error:
        check(str(error) == '_rjem_malloc', 'unexpected failure')
        print('rejected malloc RELATIVE redirected to sdallocx')
    else:
        raise ValueError('accepted redirected binding')
    lib = Path(subprocess.check_output(['rustc', '+1.95.0', '--print', 'target-libdir'],
                                       text=True).strip()) / 'liballoc-6e6df4ffe0af4d15.rlib'
    check(digest(lib.read_bytes()) ==
          '74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368', 'rlib')
    member, = [s for s in subprocess.check_output(['ar', 't', lib], text=True).splitlines()
               if s.endswith('.o')]
    obj = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
    symbols = obj.get_section_by_name('.symtab')
    targets = {'17capacity_overflow': 0x141e280, '18handle_alloc_error': 0x141e251,
               '26___rust_alloc_error_handler': 0x5c827a0}
    for suffix, a in [('12handle_error', 0x141e264), ('18handle_alloc_error', 0x141e251)]:
        sec, = [s for s in obj.iter_sections() if s.name.startswith('.text.')
                and s.name.endswith(suffix)]
        b = bytearray(sec.data())
        for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
            sym = symbols.get_symbol(r['r_info_sym']).name
            dest, = [v for k, v in targets.items() if sym.endswith(k)]
            slot, = [p for p, name in got.items() if name == hex(dest) and
                     0x64df458 <= p < 0x64ee158]
            check(r['r_info_type'] == 9 and r['r_addend'] == -4 and dest in frames, sym)
            o = r['r_offset']
            struct.pack_into('<i', b, o, slot-a-o-4)
            print('rlib', hex(a+o), sym, hex(slot), hex(dest))
        check(b == code[a-base:frames[a]-base], suffix)
        if a == 0x141e264:
            check(('jne', '0x141e273') in [(m, op) for _, _, m, op in MD.disasm_lite(b, a)],
                  'RawVec branch')
    return got


if __name__ == '__main__':
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        main()
    result = stdout.getvalue()
    if '--check' in sys.argv:
        check(result == (HERE / 'offline.log').read_text(), 'offline comparison changed')
    print(result, end='')

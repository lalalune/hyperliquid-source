"""Replay the colliding .data.rel.ro comparisons against node #115."""
from bisect import bisect_left
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(condition, msg):
    if not condition:
        raise ValueError(msg)


REV = 'f188e18675e538c2f2cc7dc02e3900b472651099'


def git(*args):
    return subprocess.check_output(['git', '--no-lazy-fetch', *args], cwd=ROOT)


def revised():
    # Compare the registry change at the withdrawal commit, independent of later shards.
    index = 'research/data-windows.json'
    original = git('show', f'{REV}^:{index}')
    check(original == git('show', f'{REV}:{index}'), 'registry index changed')
    reg = json.loads(original)
    edits = git('diff', '--name-only', REV + '^', REV, '--', 'research/data-windows/').decode().splitlines()
    check(len(edits) == 12 and set(edits) <= set(reg['shards']), 'withdrawal scope')
    withdrawn, active = {}, {}
    for path in edits:
        before = json.loads(git('show', f'{REV}^:{path}'))['data_windows']
        after = json.loads(git('show', f'{REV}:{path}'))['data_windows']
        keep = {w['id'] for w in after}
        check([w for w in before if w['id'] in keep] == after, 'edited retained rows')
        for w in before:
            if w['id'] not in keep:
                check(w['id'] not in withdrawn, 'duplicate withdrawal')
                withdrawn[w['id']] = w
    check(len(withdrawn) == 1096, 'withdrawals')
    addresses = {w['address'] for w in withdrawn.values()}
    check(len(addresses) == 964, 'distinct addresses')
    def record(w):
        if w['address'] in addresses:
            check(w['address'] not in active and w['id'] not in withdrawn, 'double count')
            active[w['address']] = w
    for row in reg['data_windows']:
        record(row)
    with subprocess.Popen(['git', '--no-lazy-fetch', 'cat-file', '--batch'], cwd=ROOT,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as cat:
        for path in reg['shards']:
            cat.stdin.write(f'{REV}:{path}\n'.encode())
            cat.stdin.flush()
            _, kind, size = cat.stdout.readline().split()
            check(kind == b'blob', 'shard type')
            data = json.loads(cat.stdout.read(int(size)))
            check(cat.stdout.read(1) == b'\n', 'shard delimiter')
            for row in data['data_windows']:
                record(row)
        cat.stdin.close()
        check(cat.wait() == 0, 'git cat-file')
    check(active.keys() == addresses, 'lost comparison')
    return reg, withdrawn, active


def compare_rows(a, b, read):
    keys = ('target', 'section', 'address', 'size', 'target_body_sha256')
    check(all(a[k] == b[k] for k in keys), 'different target extents')
    check(a['source']['path'] != b['source']['path'], 'same source file')
    check(read(a) == read(b), 'different bytes or fixups')


def verify(emit):
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha256(node).hexdigest() == DIGEST, 'node #115')
    reg, withdrawn, active = revised()

    @lru_cache(None)
    def blob(path):
        data = (ROOT / path).read_bytes()
        check(sha256(data).hexdigest() == reg['evidence_sha256'][path], path)
        return data

    @lru_cache(None)
    def doc(path):
        return json.loads(blob(path))

    # Section coordinates and the file-backed part of the RELRO load segment.
    shoff, = struct.unpack_from('<Q', node, 40)
    def section(i):
        return struct.unpack_from('<QQQ', node, shoff + i * 64 + 16)
    start, offset, size = section(23)
    check((start, offset, size) == (0x63f3c20, 0x63f1c20, 0xeb628), '.data.rel.ro')
    _, rela, count = section(9)
    slots = list(struct.iter_unpack('<QQq', node[rela:rela + count]))
    slots.sort()
    addresses = [r[0] for r in slots]

    text, textoff, textsize = section(15)
    xrefs = set()

    def read(w):
        a, n = w['address'], w['size']
        check(w['target'] == 'node115' and w['section'] == '.data.rel.ro'
              and start <= a < a + n <= start + size, 'section')
        src = w['source']
        check(src['encoding'] == 'binary' and src['length'] == n, 'source')
        raw = blob(src['path'])[src['offset']:src['offset'] + n]
        check(sha256(raw).hexdigest() == src['body_sha256'] == w['target_body_sha256']
              and raw == node[a-start+offset:a-start+offset+n], 'raw comparison')
        ptr = w['relocations']
        refs = doc(ptr['path'])
        for k in ptr['pointer']:
            refs = refs[k]
        fields = sorted((a + r['offset'], r.get('kind', r.get('type')), r['addend']) for r in refs)
        check(fields == slots[bisect_left(addresses, a):bisect_left(addresses, a+n)],
              'different RELA slots or addends')
        check(0 < 8*len(fields) < n and all(t == 8 and a <= v <= a+n-8
              and raw[v-a:v-a+8] == bytes(8) for v, t, _ in fields), 'RELATIVE field')
        if w['id'].startswith('node115-vaults-relro-'):
            key, number, part = ptr['pointer']
            check((key, part) == ('sections', 'relocations'), 'section reference')
            r = doc(ptr['path'])[key][number]
            ins, code = int(r['instruction'], 16), bytes.fromhex(r['raw'])
            off = textoff + ins - text
            check(text <= ins < ins + len(code) <= text + textsize
                  and node[off:off + len(code)] == code, 'reference bytes')
            disp, = struct.unpack_from('<i', code, len(code)-4)
            check(ins + len(code) + disp == a + r['symbol_offset'] + r['addend'] + 4,
                  'consumer PC32 destination')
            xrefs.add(a)
        return raw, fields

    kept = {}
    counts = Counter()
    bindings = []
    for name, a in sorted(withdrawn.items()):
        b = active[a['address']]
        bindings.append((hex(a['address']), str(a['size']), name, b['id'], a['component'],
                         b['component'], a.get('dependency', '-'), b.get('dependency', '-')))
        compare_rows(a, b, read)
        kept[b['address']] = b
        counts['component_differences'] += a['component'] != b['component']
        counts['dependency_differences'] += a.get('dependency') != b.get('dependency')
        counts['redundant_bytes'] += a['size']
    for b in kept.values():
        raw, fields = read(b)
        counts['unique_bytes'] += len(raw)
        counts['unique_relocations'] += len(fields)
    check(len(xrefs) == 718, 'consumer count')
    example = kept[0x643aef0]
    payload, fields = read(example)
    strings = []
    for i, (slot, _, addr) in enumerate(fields):
        length, = struct.unpack_from('<Q', payload, i*16+8)
        check(slot == example['address'] + i*16 and length == 1, 'string pair')
        strings.append(node[addr:addr+length])
    check(strings == [b'e', b'a', b'd'], 'string destinations')
    check(node[0x1df0b70-0x1000:0x1df0b77-0x1000] == bytes.fromhex('488d1579a36404'),
          'example LEA')
    for bad in (dict(a, size=a['size'] + 1), dict(a, address=a['address'] + 1),
                dict(a, source=dict(a['source'], body_sha256='0'*64)),
                dict(a, relocations=b['relocations'], source=b['source'])):
        try:
            compare_rows(bad, b, read)
        except ValueError:
            continue
        raise AssertionError('accepted bad extent, digest or repeated source')
    print('node #115', DIGEST)
    tab = 'address\tsize\twithdrawn\tretained\told_component\tcomponent\told_dependency\tdependency\n'
    tab += ''.join('\t'.join(row) + '\n' for row in bindings)
    if emit:
        (HERE / 'bindings.tsv').write_text(tab)
    else:
        check(tab == (HERE / 'bindings.tsv').read_text(), 'binding ledger changed')
    print(REV, len(withdrawn), 'withdrawn rows,', len(kept), 'distinct affected intervals')
    print(json.dumps(counts, sort_keys=True))
    print(len(xrefs), 'PC32 consumers checked, 0x1df0b70 -> 0x643aef0', strings)
    print('4 controls rejected')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--emit', action='store_true')
    verify(parser.parse_args().emit)

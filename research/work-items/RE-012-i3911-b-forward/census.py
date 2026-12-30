"""Reconcile upper first-party transport leads at a frozen registry revision."""
import argparse
import csv
import json
import gzip
from pathlib import Path
import runpy
import subprocess
import struct
from collections import Counter, defaultdict

HERE = Path(__file__).resolve().parent
v = runpy.run_path(str(HERE / 'verify.py'))
require = v['require']
REV = 'a72de45ed1992c5e074e835edd37db9dd7427f49'
BASE = 0x4780000
INV = 'research/work-items/RE-012-node115-transport-mapped-inventory/inventory.tsv'


def registry(rev):
    def read(path):
        return subprocess.check_output(['git', 'show', rev+':'+path], cwd=v['ROOT'])

    index = json.loads(read('research/byte-windows.json'))
    rows = {}
    for shard in [None, *index['shards']]:
        for row in (index if shard is None else json.loads(read(shard)))['windows']:
            if row['target'] == 'node115' and row['start'] >= BASE:
                require(row['start'] not in rows, 'duplicate FDE start')
                rows[row['start']] = row
    inv = {int(r['start'], 16): r for r in csv.DictReader(read(INV).decode().splitlines(), delimiter='\t')
           if int(r['start'], 16) >= BASE}
    fp = {a for a, r in rows.items() if r['component'] == 'transport' and not r.get('dependency')}
    result = []
    for a in sorted(set(inv) | fp):
        row = rows.get(a)
        if a in inv:
            end, digest = int(inv[a]['end'], 16), inv[a]['sha256']
        else:
            end, digest = row['end'], row['target_body_sha256']
        status, label = 'unregistered', ''
        if row:
            require((end, digest) == (row['end'], row['target_body_sha256']), 'extent or digest drift')
            label = row['id']
            status = (row.get('comparison_mode') or 'registered') if a in fp else row['component']
        result.append(dict(start=a, end=end, sha256=digest, inventory=a in inv, status=status, window=label))
    return result


# Scalar and SIMD memory operand widths. Plain string arguments carry a
# separate length (the display/format strings use the low bit for tagging).
NUMERIC = {0x4597a8: 8, 0x459b70: 8, 0x451210: 16, 0x450170: 16, 0x458d50: 8, 0x459010: 8}
STRINGS = {0x93c582: 23, 0x93c5a2: 9, 0x93c5ab: 25, 0x93c5c4: 26, 0x93a6a3: 22, 0x93c5de: 14,
           0x93c5ec: 9, 0x94ca6b: 115, 0x93a9f7: 43, 0x9362ba: 9}
FORMATS = {0x431e1d, 0x4326d0, 0x4492a0, 0x441667, 0x445e7d, 0x449e2b, 0x44e70c, 0x43460d}
TABLES = {
    0x5ab2680: [0x939f44, 0x939f54, 0x939f64],
    0x5ab2e60: [0x939f74, 0x939f84, 0x939f94, 0x939fa4, 0x939fb4, 0x939fc8],
    0x5ab4390: [0x93a02c, 0x93a044, 0x93a054, 0x93a064, 0x93a074, 0x93a084, 0x93a094],
    0x5ab5be0: [0x93a0a4, 0x93a0b4, 0x93a0c4, 0x93a0d4, 0x93a0e4],
}


def poll_ref(im, start, insns, pc, dest):
    if dest in TABLES[start]:
        count = {0x939fb4: 5, 0x93a02c: 6}.get(dest, 4)
        blob = im.read(dest, count*4)
        targets = [dest+offset for offset, in struct.iter_unpack('<i', blob)]
        require(all(a in insns for a in targets), 'off-instruction dispatch')
        branch = pc+14
        if pc == 0x5ab27bb:
            require(insns[branch] == 'mov QWORD PTR [rsp+0x28],rdx'
                    and insns[branch+5] == 'mov QWORD PTR [rsp+0x20],rsi', 'connect spills')
            branch += 10
        require(insns[pc].startswith('lea rcx,[rip') and
                insns[pc+7] == 'movsxd rax,DWORD PTR [rcx+rax*4]' and
                insns[pc+11] == 'add rax,rcx' and insns[branch] == 'jmp rax', 'dispatch sequence')
        detail = dict(kind='relative dispatch', targets=targets)
    elif dest in NUMERIC:
        n = NUMERIC[dest]
        require(('XMMWORD' if n == 16 else 'QWORD') in insns[pc], 'constant width')
        blob = im.read(dest, n)
        detail = dict(kind='numeric')
    elif dest in STRINGS:
        blob = im.read(dest, STRINGS[dest])
        detail = dict(kind='text', text=blob.decode())
    else:
        require(dest in FORMATS, 'unknown poll reference')
        blob = im.read(dest, 96).partition(b'\0')[0]
        require(len(blob) < 96, 'unterminated template')
        blob += b'\0'
        pos, parts = 0, []
        while pos < len(blob)-1:
            n = blob[pos]
            pos += 1
            if n == 0xc0:
                parts.append(None)
            else:
                require(0 < n < 128 and pos+n < len(blob), 'template literal')
                parts.append(blob[pos:pos+n].decode())
                pos += n
        detail = dict(kind='template', parts=parts)
    return dict(pc=pc, address=dest, length=len(blob), sha256=v['bp'].digest(blob), **detail)


def census(rows):
    im = v['Image'](v['NODE'])
    require(v['bp'].digest(im.data) == v['SHA'], 'target digest')
    def inside(section, address):
        s = im.secs[section]
        return s['addr'] <= address < s['addr']+s['size']

    slots = defaultdict(list)
    for address, dest in im.slots.items():
        if inside('.data.rel.ro', address):
            slots[dest].append(address)
    out, counts, sizes = [], Counter(), Counter()
    rodata = set()
    for row in rows:
        a, b = row['start'], row['end']
        require(a >= BASE and im.fdes[a]['end'] == b and inside('.text', a)
                and v['bp'].digest(im.read(a, b-a)) == row['sha256'], 'FDE identity')
        refs, insns = [], {}
        cursor = a
        for pc, raw, op, dest in v['disasm'](v['NODE'], a, b):
            require(pc == cursor and '(bad)' not in op, 'disassembly gap')
            insns[pc] = op
            cursor += len(raw)
            if 'rip' in op and dest is not None and inside('.rodata', dest):
                refs.append([pc, dest])
                rodata.add(dest)
        out.append(dict(start=a, incoming=sorted(slots[a]), rodata=refs))
        require(cursor == b, 'short disassembly')
        if a in TABLES:
            out[-1]['details'] = [poll_ref(im, a, insns, pc, dest) for pc, dest in refs]
            require(set(TABLES[a]) <= {dest for _, dest in refs}, 'missing dispatch')
        counts[row['status']] += 1
        sizes[row['status']] += b-a
    return dict(revision=REV, target=v['SHA'], counts=counts, sizes=sizes, rodata_targets=len(rodata),
                slots=sum(len(r['incoming']) for r in out), referenced=sum(bool(r['incoming']) for r in out),
                rows=out)


OWNER_REV = '1183c359e4604db71899ca92b082cea5c0fc5e89'
OWNER_HASH = '20c23ae5e42fe04fd0009ad94a81afa17d85696adc243f98129cf0d2b90c4e60'


def crosscheck(rows, path):
    """Treat owner labels as independent leads, never as additional credit."""
    require(v['bp'].digest(path.read_bytes()) == OWNER_HASH, 'owner snapshot')
    group = {r['start']: r for r in rows}
    conflicts, additional = [], []
    im = v['Image'](v['NODE'])
    require(v['bp'].digest(im.data) == v['SHA'], 'target digest')
    seen = set()
    with gzip.open(path, 'rt') as stream:
        for record in csv.DictReader(stream, delimiter='\t'):
            a = int(record['start_va'], 16)
            if a < BASE:
                continue
            ours = record['owner'] == 'component:transport'
            if a not in group and not ours:
                continue
            end = int(record['end_va'], 16)
            require(im.fdes[a]['end'] == end and a not in seen, 'owner extent')
            seen.add(a)
            if a in group and ours:
                continue
            entry = dict(start=a, end=end, sha256=v['bp'].digest(im.read(a, end-a)),
                         **{k: record[k] for k in ('owner', 'class', 'rule', 'evidence', 'registered_as')})
            (conflicts if a in group else additional).append(entry)
    require(group.keys() <= seen, 'missing owner rows')
    return dict(revision=OWNER_REV, sha256=OWNER_HASH, different=conflicts, additional=additional)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='rebuild frozen snapshot from git')
    parser.add_argument('--owners', type=Path, help='cross-check a local copy of the pinned owner snapshot')
    args = parser.parse_args()
    base = HERE / 'upper.json'
    rows = registry(REV) if args.write else json.loads(base.read_text(encoding="utf-8"))['selection']
    if args.owners:
        owners = crosscheck(rows, args.owners)
        data = json.dumps(owners, indent=2)+'\n'
        out = HERE / 'ownership.json'
        if args.write:
            out.write_text(data, encoding="utf-8")
        else:
            require(out.read_text(encoding="utf-8") == data, 'ownership comparison changed')
        print('different', len(owners['different']), 'additional', len(owners['additional']))
    result = census(rows)
    text = json.dumps(dict(selection=rows, evidence=result), indent=2)+'\n'
    if args.write:
        base.write_text(text, encoding="utf-8")
    else:
        require(text == base.read_text(encoding="utf-8"), 'census changed')
    print({k: val for k, val in result.items() if k != 'rows'})

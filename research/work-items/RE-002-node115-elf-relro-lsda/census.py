"""RE-002 #3929. Join distinct RELRO slots to unwind records and action chains."""
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records, sections, sleb, uleb

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TYPE_SLOT = 0x64fee78


def require(ok, message):
    if not ok:
        raise ValueError(message)


def chain(data, start, end, action):
    """Action is one-based. A signed link is relative to its own field."""
    pos = start + action - 1
    seen = set()
    filters = []
    while True:
        require(start <= pos < end and pos not in seen, 'invalid action link')
        seen.add(pos)
        value, link = sleb(data, pos, end)
        require(value in (-1, 0, 1, 2), 'unexpected filter')
        filters.append(value)
        step, _ = sleb(data, link, end)
        if not step:
            return tuple(filters)
        pos = link + step


def decode(data, pos, limit):
    """Decode the encodings seen on #115. All offsets are ELF VAs here."""
    require(data[pos:pos+2] in (b'\xff\xff', b'\xff\x9b'), 'LSDA header')
    typed = data[pos+1] == 0x9b
    pos += 2
    base = None
    if typed:
        delta, pos = uleb(data, pos, limit)
        base = pos + delta
        require(base <= limit and base % 4 == 0, 'type base')
    require(pos < limit and data[pos] == 1, 'call-site encoding')
    length, pos = uleb(data, pos+1, limit)
    end = pos + length
    require(end <= (base or limit), 'call-site bounds')
    sites = []
    filters = set()
    while pos < end:
        start, pos = uleb(data, pos, end)
        n, pos = uleb(data, pos, end)
        pad, pos = uleb(data, pos, end)
        action, pos = uleb(data, pos, end)
        require(not action or (pad and typed), 'action without pad or type table')
        seq = chain(data, end, base, action) if action else ()
        filters.update(seq)
        sites.append((start, n, pad, action, seq))
    type_slots = {}
    count = max(filters | {0})
    if count:
        require(end <= base-4*count, 'missing type entry')
        for index in range(1, count+1):
            entry = base-4*index
            delta, = struct.unpack_from('<i', data, entry)
            type_slots[index] = entry+delta if delta else 0
            require(type_slots[index] in (0, TYPE_SLOT), 'indirect type descriptor')
        for _, _, _, action, seq in sites:
            if action:
                require(chain(data, end, base-4*count, action) == seq, 'overlapping type entry')
    pos = base or end
    if -1 in filters:
        require(pos < limit and data[pos] == 0, 'exception specification')
        pos += 1
    # Some untyped records are byte-aligned. Never round past the next header.
    after = pos
    while after < limit and data[after] == 0:
        after += 1
    require(after-pos <= 3, 'inter-record padding')
    return after, sites, type_slots, after-pos


def headers(data, lo, hi, slots, relocated):
    candidates = {}
    for va in sorted(p-24 for p in slots if p >= lo+24):
        require(va+32 <= hi and va % 8 == 0, 'slot extent')
        if va+8 in relocated or va+16 in relocated:
            continue
        drop, size, align = struct.unpack_from('<QQQ', data, va-lo)
        if va not in slots and (va in relocated or drop):
            continue
        if size < 1 << 30 and align in {1 << k for k in range(13)} and size % align == 0:
            candidates[va] = (size, align)
    roles = {}
    adjacent = []
    for va in candidates:
        if va in slots:
            roles[va] = ('drop', va)
        p = va+24
        while p in slots and p not in candidates:
            require(p not in roles, 'shared method slot')
            roles[p] = ('method' if va in slots else 'null_drop_method', va)
            p += 8
        if p in candidates and va in slots and p in slots:
            adjacent.append([va, p])
    return candidates, roles, adjacent


def census(export=None):
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'node #115 digest')
    secs = {s['name']: s for s in sections(data)}

    def part(name):
        s = secs[name]
        return data[s['offset']:s['offset']+s['size']]

    def span(name):
        s = secs[name]
        return range(s['address'], s['address']+s['size'])

    fdes = {f['start']: f for f in eh_frame_records(data)[1]}
    owners = {f['lsda']: a for a, f in fdes.items() if f['lsda']}
    require(len(owners) == 52682 and len(fdes) == 135313, 'FDE owners')
    dr, text = span('.data.rel.ro'), span('.text')
    slots, moved = {}, set()
    type_name = None
    for p, info, dest in struct.iter_unpack('<QQq', part('.rela.dyn')):
        if p == TYPE_SLOT:
            require((info & 0xffffffff, dest) == (1, 0), 'type binding')
            name, = struct.unpack_from('<I', part('.dynsym'), (info >> 32)*24)
            type_name = part('.dynstr')[name:].split(b'\0', 1)[0].decode()
        if p in dr:
            require(p not in moved, 'duplicate dynamic relocation')
            moved.add(p)
            if info == 8 and dest in text:
                require(dest in fdes, 'mid-FDE pointer')
                slots[p] = dest
    require(type_name == '_ZTISt9exception', 'RTTI symbol')
    tables, roles, adjacent = headers(part('.data.rel.ro'), dr.start, dr.stop, slots, moved)
    by_target = defaultdict(set)
    slot_rows = ['slot\tfde\trole\theader\tsize\talign\tlsda']
    for p, a in sorted(slots.items()):
        role, v = roles.get(p, ('other', 0))
        by_target[a].add(role)
        size, align = tables.get(v, (0, 0))
        slot_rows.append(f"{p:x}\t{a:x}\t{role}\t{v:x}\t{size}\t{align}\t{fdes[a]['lsda'] or 0:x}")
    area = span('.gcc_except_table')
    require(area.start == secs['.gcc_except_table']['offset'], 'LSDA file mapping')
    v = area.start
    visited, pads = set(), set()
    classes = defaultdict(Counter)
    typed_sites = []
    sites_digest = hashlib.sha256()
    site_log = export.open('w') if export else None
    if site_log:
        site_log.write('lsda\tfde\tstart_offset\tlength\tpad_offset\taction\tfilters\n')
    try:
        while v < area.stop:
            after, sites, type_slots, pad_bytes = decode(data, v, area.stop)
            a = owners.get(v)
            if a:
                visited.add(v)
            group = 'unreferenced' if not a else 'relro' if a in by_target else 'other_fde'
            counts = classes[group]
            counts.update(tables=1, bytes=after-v, padding=pad_bytes, sites=len(sites))
            for start, n, pad, action, seq in sites:
                if a:
                    size = fdes[a]['end'] - a
                    require(start+n <= size and pad < size, 'out of FDE')
                    if pad:
                        pads.add((a, pad))
                if any(type_slots.get(i) for i in seq):
                    typed_sites.append([v, a, start, n, pad])
                key = ','.join(map(str, seq)) if action else 'cleanup' if pad else 'no_pad'
                counts[key] += 1
                row = f'{v:x}\t{a or 0:x}\t{start:x}\t{n:x}\t{pad:x}\t{action}\t{key}\n'
                sites_digest.update(row.encode())
                if site_log:
                    site_log.write(row)
            v = after
    finally:
        if site_log:
            site_log.close()
    require(visited == owners.keys() and v == area.stop, 'missed LSDA boundary')
    slot_text = '\n'.join(slot_rows)+'\n'
    if export:
        export.with_name('slots.tsv').write_text(slot_text, encoding="utf-8")
    summary = dict(target_sha256=SHA, tables=len(tables), drop_tables=len(tables.keys() & slots.keys()),
                   adjacent_pairs=len(adjacent), examples=adjacent[:3], slots=len(slots),
                   slot_roles=Counter(x.split('\t')[2] for x in slot_rows[1:]),
                   target_roles=Counter('+'.join(sorted(r)) for r in by_target.values()),
                   unique_linked_pads=len(pads), classes=classes, type_slot=TYPE_SLOT,
                   symbol=type_name, typed_sites=typed_sites, sites_sha256=sites_digest.hexdigest(),
                   slots_sha256=hashlib.sha256(slot_text.encode()).hexdigest())
    return summary, by_target


if __name__ == '__main__':
    dest = None
    if '--export' in sys.argv:
        out = ROOT / 'work' / HERE.name
        out.mkdir(parents=True, exist_ok=True)
        dest = out / 'sites.tsv'
    result, targets = census(dest)
    require(result == json.loads((HERE / 'records.json').read_text(encoding="utf-8")), 'census drift')
    print(HERE.name, SHA)
    for k in ('slots', 'tables', 'adjacent_pairs', 'slot_roles', 'unique_linked_pads', 'classes'):
        print(k, result[k])
    aligned = {(w['start'], w['end']) for w in
               json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    extents = eh_frame_records((ROOT / 'artifacts/node/115/hl-node').read_bytes())[1]
    missing = {f['start'] for f in extents if f['start'] in targets and (f['start'], f['end']) not in aligned}
    print('live unmatched', len(missing), 'of', len(targets),
          Counter('+'.join(sorted(targets[a])) for a in missing))
    if dest:
        dest.with_name('unmatched.txt').write_text(''.join(f'{a:x}\n' for a in sorted(missing)), encoding="utf-8")

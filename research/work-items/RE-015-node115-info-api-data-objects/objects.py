import bisect, collections, glob, gzip, hashlib, io, json, lzma, struct, sys
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OBJECTS = ROOT / 'research/work-items/RE-002-node115-data-objects/objects.tsv.xz'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
raw = BIN.read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
shoff, = struct.unpack_from('<Q', raw, 0x28); shentsize, shnum, shstrndx = struct.unpack_from('<HHH', raw, 0x3a)
hdr = [struct.unpack_from('<IIQQQQIIQQ', raw, shoff + i * shentsize) for i in range(shnum)]
strtab = hdr[shstrndx][4]
name = lambda h: raw[strtab + h[0]:raw.index(b'\0', strtab + h[0])].decode()
text = next(h for h in hdr if name(h) == '.text')
tv, to, ts = text[3], text[4], text[5]
d = np.frombuffer(raw[to:to + ts], dtype=np.uint8)
n = len(d) - 4
disp = d[1:1 + n - 1].astype(np.int64)
disp = (d[1:n].astype(np.int64) | (d[2:n + 1].astype(np.int64) << 8) | (d[3:n + 2].astype(np.int64) << 16) | (d[4:n + 3].astype(np.int64) << 24))
disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
modrm_rip = (d[:n - 1] & 0xc7) == 5
site = np.nonzero(modrm_rip)[0]
tgt = tv + site + 5 + disp[site]
order = np.argsort(tgt); tgt_s = tgt[order]; site_s = site[order]
fdes = []
for line in gzip.open(OWNERS, 'rt'):
    f = line.rstrip('\n').split('\t')
    if f[0].startswith('0x'):
        fdes.append((int(f[0], 16), int(f[1], 16)))
fdes.sort(); fstarts = [a for a, _ in fdes]
def fde_of(va):
    i = bisect.bisect_right(fstarts, va) - 1
    return fdes[i] if i >= 0 and fdes[i][0] <= va < fdes[i][1] else None
covered = []
labels = {}
for p in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
    for w in json.load(open(p))['windows']:
        if w.get('target') == 'node115':
            covered.append((w['start'], w['end'], w['component']))
            labels.setdefault(w['start'], w.get('label', ''))
for w in json.load(open(ROOT / 'research/byte-windows.json')).get('windows', []):
    if w.get('target') == 'node115':
        covered.append((w['start'], w['end'], w['component']))
        labels.setdefault(w['start'], w.get('label', ''))
covered.sort(); cstarts = [a for a, _, _ in covered]
def window_at(start):
    i = bisect.bisect_left(cstarts, start)
    return covered[i] if i < len(covered) and covered[i][0] == start else None
rows = []
for line in lzma.open(OBJECTS, 'rt'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 5 or 'info-api' not in f[4].split('+'):
        continue
    va, size, kind, equal, owners = int(f[0], 16), int(f[1]), f[2], int(f[3]), f[4]
    lo = np.searchsorted(tgt_s, va); hi = np.searchsorted(tgt_s, va + size)
    users = sorted({fde_of(int(tv + s)) for s in site_s[lo:hi]} - {None})
    rows.append(dict(va=hex(va), size=size, kind=kind, equal=equal, owners=owners,
                     code_users=[dict(fde=hex(a), size=b - a, window=(window_at(a) or (0, 0, None))[2]) for a, b in users]))
TABLE_PACKETS = ['research/work-items/RE-015-node115-info-api-identity-batch-10/records.json',
                 'research/work-items/RE-015-node115-info-api-identity-batch-11/records.json']
rodata = next(h for h in hdr if name(h) == '.rodata')
def node_read(va, size):
    return raw[rodata[4] + va - rodata[3]:rodata[4] + va - rodata[3] + size]
packet_tables = []
for rel in TABLE_PACKETS:
    rec = json.load(open(ROOT / rel))['records'][0]
    start = rec['start']
    tables = sorted((r for r in rows if r['kind'] == 'jump table' and [u['fde'] for u in r['code_users']] == [hex(start)]),
                    key=lambda r: int(r['va'], 16))
    node_offsets = []
    for r in tables:
        va = int(r['va'], 16)
        node_offsets += [va + e - start for e in struct.unpack(f"<{r['size'] // 4}i", node_read(va, r['size']))]
    same = node_offsets == rec['jump_tables']
    packet_tables.append(dict(packet=rel, function=hex(start), tables=[r['va'] for r in tables],
                              bytes=sum(r['size'] for r in tables), entries=len(node_offsets),
                              recorded_entries=len(rec['jump_tables']), equal=same))
    if same:
        for r in tables:
            r['equal_in_packet'] = rel
SOURCE_TABLES = dict(packet='research/work-items/RE-015-node115-info-api-identity-batch-9',
                     source='harness/myinner/src/request.rs', lengths=0x641928, weights=0x618238, names=0x6460d58)
def file_read(va, size):
    h = next(h for h in hdr if h[3] and h[3] <= va < h[3] + h[5])
    return raw[h[4] + va - h[3]:h[4] + va - h[3] + size]
def source_tables():
    import re
    path = Path(sys.argv[sys.argv.index('--source') + 1]) if '--source' in sys.argv else ROOT / SOURCE_TABLES['packet'] / SOURCE_TABLES['source']
    src = path.read_text()
    rows = re.findall(r'^    (\w+) (\d+),$', src, re.M)
    names = [('InfoRequest::' + n).encode() for n, _ in rows]
    weights = [int(w) for _, w in rows]
    count = len(rows)
    rela = next(h for h in hdr if name(h) == '.rela.dyn')
    addend = {slot: a for slot, _, a in struct.iter_unpack('<QQq', raw[rela[4]:rela[4] + rela[5]])}
    want_len = struct.pack(f'<{count}Q', *map(len, names))
    want_w = struct.pack(f'<{count}Q', *weights)
    got_names = [file_read(addend[SOURCE_TABLES['names'] + 8 * i], len(n)) for i, n in enumerate(names)
                 if SOURCE_TABLES['names'] + 8 * i in addend]
    out = dict(SOURCE_TABLES, entries=count,
               lengths_equal=file_read(SOURCE_TABLES['lengths'], 8 * count) == want_len,
               weights_equal=file_read(SOURCE_TABLES['weights'], 8 * count) == want_w,
               name_pointers_relocated=len(got_names) == count,
               names_equal=got_names == names,
               pointer_words_zero=file_read(SOURCE_TABLES['names'], 8 * count) == bytes(8 * count))
    for k in ('lengths', 'weights', 'names'):
        out[k] = hex(out[k])
    return out
source_check = source_tables()
if all(source_check[k] for k in ('lengths_equal', 'weights_equal', 'name_pointers_relocated', 'names_equal')):
    for r in rows:
        if int(r['va'], 16) in (0x641928, 0x618238, 0x6460d58) and r['size'] == 8 * source_check['entries']:
            r['source_implied_in_packet'] = SOURCE_TABLES['packet']
def vtable_slots():
    """Each 8-byte word of an info-api Rust vtable: a .rela.dyn slot (pointer) or a plain word (size, align, ...)."""
    rela = next(h for h in hdr if name(h) == '.rela.dyn')
    addend = {slot: a for slot, _, a in struct.iter_unpack('<QQq', raw[rela[4]:rela[4] + rela[5]])}
    out = dict(vtables=0, bytes=0, pointer_slots=0, pointer_slots_at_registered_window_start=0,
               pointer_slots_at_unmatched_candidate=0, plain_words=0, unregistered_targets=[])
    for r in rows:
        if r['kind'] != 'Rust vtable':
            continue
        va, size = int(r['va'], 16), r['size']
        out['vtables'] += 1; out['bytes'] += size
        for at in range(va, va + size, 8):
            if at not in addend:
                out['plain_words'] += 1
                continue
            out['pointer_slots'] += 1
            label = labels.get(addend[at])
            if label is None:
                out['unregistered_targets'].append([hex(addend[at]), hex(va)])
            elif 'unmatched same-extent candidate' in label:
                out['pointer_slots_at_unmatched_candidate'] += 1
            else:
                out['pointer_slots_at_registered_window_start'] += 1
    return out
by_kind = collections.defaultdict(lambda: [0, 0, 0, 0, 0])
for r in rows:
    k = by_kind[r['kind']]; k[0] += 1; k[1] += r['size']; k[2] += r['equal']
    if r['owners'] == 'info-api': k[3] += r['size']
    if r['equal'] < r['size'] and r['code_users'] and all(u['window'] for u in r['code_users']): k[4] += r['size'] - r['equal']
summary = dict(objects=len(rows), bytes=sum(r['size'] for r in rows), equal=sum(r['equal'] for r in rows),
               exclusive_bytes=sum(r['size'] for r in rows if r['owners'] == 'info-api'),
               unequal_bytes_all_code_users_registered=sum(v[4] for v in by_kind.values()),
               unequal_bytes_without_code_user=sum(r['size'] - r['equal'] for r in rows if not r['code_users']),
               unequal_bytes_equal_in_info_packet=sum(r['size'] - r['equal'] for r in rows if r.get('equal_in_packet')),
               unequal_bytes_source_implied=sum(r['size'] - r['equal'] for r in rows if r.get('source_implied_in_packet')))
uncmp = collections.Counter()
for r in rows:
    if r['equal'] < r['size']:
        for u in r['code_users']:
            if not u['window']:
                uncmp[(u['fde'], u['size'])] += r['size'] - r['equal']
report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA),
              input=dict(objects='research/work-items/RE-002-node115-data-objects/objects.tsv.xz',
                         owners='research/work-items/RE-001-node115-function-owners/owners.tsv.gz', registry='research/byte-windows.json windows + research/byte-windows/*.json'),
              method='objects whose RE-002 owner list names info-api; code users = FDEs with a RIP-relative modrm operand (mod 00, rm 101, disp32 last) that lands inside the object',
              summary=summary,
              jump_tables_checked_against_packets=packet_tables,
              tables_implied_by_harness_source=source_check,
              vtable_slots=vtable_slots(),
              by_kind={k: dict(objects=v[0], bytes=v[1], equal=v[2], exclusive_bytes=v[3], unequal_bytes_all_code_users_registered=v[4]) for k, v in sorted(by_kind.items(), key=lambda kv: -kv[1][1])},
              unregistered_code_users=[dict(fde=a, size=s, unequal_object_bytes=b) for (a, s), b in uncmp.most_common()],
              objects=rows)
print(json.dumps(report, indent=1, sort_keys=True))

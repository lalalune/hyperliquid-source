"""Predict without reading linked candidates, comparison records or pilot destinations."""
from bisect import bisect_left
import struct
from common import (ALL, DIGEST, DEBUG, ITER, ONCE, PILOT, base_inputs, canonical, field_map,
                    one, place, require, sha, signature, u, unpack_frame)
from blind import View
from families import Roles, norm


def units(roles, a, code, fields):
    rows = [r for r in roles.objects if hex(a) in r['matches']]
    if a in ITER:
        rows = [r for r in rows if r['group'] == 'layout-more2']
    if a in ONCE:
        rows = [r for r in rows if 'call_once_force' in r['symbol']]
    if a == DEBUG:
        rows = [r for r in rows if r['relocations'][0].get('literal') == 'BookOrderKey']
    r = one(rows, ('Rust probe', hex(a)))
    require(r['length'] == len(code) and r['code_sha256'] == sha(code) and
            [signature(x) for x in r['relocations']] == fields, 'compiler digest or fields')
    return r


def dynamic(v):
    i = v.image
    syms = list(i._symtab('.dynsym', '.dynstr'))
    names = {}
    for section in ('.rela.dyn', '.rela.plt'):
        s = i.secs[section]
        data = memoryview(i.data)[s['offset']:s['offset']+s['size']]
        for j, (addr, info, addend) in enumerate(struct.iter_unpack('<QQq', data)):
            kind = info & 0xffffffff
            if kind == 6 and not addend:
                names[addr] = syms[info >> 32][0]
            if kind == 7 and syms[info >> 32][0] == '_Unwind_Resume':
                slot = i.secs['.plt']['address'] + 16*(j+1)
                off = i._offset('.plt', slot)
                require(not addend and i.data[off:off+2] == b'\xff\x25' and
                        slot+6+struct.unpack_from('<i', i.data, off+2)[0] == addr, 'PLT slot')
                names[slot] = '_Unwind_Resume'
    return names


def bindings(v, row, fields, dest, external):
    result = {}
    for rel, (k, kind, _) in zip(row['relocations'], fields):
        x = dest[k]
        item = dict(kind=kind, symbol=rel['symbol'], destination=x)
        if x in external:
            require(external[x] == rel['symbol'] and
                    ((kind == 9 and v.in_section('.got', x)) or
                     (kind == 4 and v.in_section('.plt', x))), 'ELF import')
            item['import'] = external[x]
        elif kind == 9:
            require(v.in_section('.got', x) and x in v.image.slots, 'GOT binding')
            item['binding'] = v.image.slots[x]
            if rel['symbol'] in ('_rjem_sdallocx', 'rocksdb_column_family_handle_destroy'):
                require(item['binding'] == {'_rjem_sdallocx': '0x635de30',
                        'rocksdb_column_family_handle_destroy': '0x5d343c0'}[rel['symbol']],
                        'linked native library')
        elif kind == 4:
            require(x in v.image.fdes, 'unresolved call target')
        else:
            require(kind == 2 and any(v.in_section(s, x) for s in ('.rodata', '.data.rel.ro')),
                    'data destination')
        result[k] = item
    return result


def encode_fde(frame, pc, fde, cie, lsda):
    cfa = bytearray(frame['cfa'])
    require(frame['range'] > 0 and cfa[0] == (4 if lsda else 0), 'frame augmentation')
    if lsda:
        require(cfa[1:5] == bytes(4) and not frame['types'], 'LSDA field')
        struct.pack_into('<i', cfa, 1, lsda-fde-17)
    return struct.pack('<IIiI', len(cfa)+12, fde+4-cie, pc-fde-8, frame['range']) + cfa


def unwind(v, row, peers, a):
    i = v.image
    frame = unpack_frame(row['frame'])
    candidate = norm(frame)
    peer_frames = [i.frame(p) for p in peers]
    require(all(not u.differences(candidate, norm(r)) for r in peer_frames), 'unwind disagreement')
    cie = one({r['cie_va'] for r in peer_frames}, 'peer CIE')
    seq = v.cie_starts[cie]
    j = bisect_left(seq, a)
    left, right = map(i.frame, seq[j-1:j+1])
    fde = left['fde'] + len(i._record_bytes(left['fde']))
    tail_length = right['fde'] - fde - 16
    tail = candidate['cfa']
    require(tail_length in (len(tail), len(tail)+4), 'nonunique FDE gap')
    candidate['cfa'] = tail.ljust(tail_length, b'\0')
    lsda = None
    gap = None
    if candidate['lsda']:
        require(left['lsda'] and right['lsda'] and not candidate['types'], 'LSDA bounds')
        begin = left['lsda_va'] + ((len(left['lsda'])+3) & -4)
        lsda = right['lsda_va'] - ((len(candidate['lsda'])+3) & -4)
        require(begin <= lsda, 'overlapping LSDA')
        if begin < lsda:
            # 0x47795c0. The earlier possible start contains a complete,
            # different gcc_except_table record. Account for it separately.
            start = i._offset('.gcc_except_table', begin)
            stop = i._offset('.gcc_except_table', lsda)
            other = u.parse_lsda(i.data, start, stop, lambda *_: None)
            require(not other['types'] and len(other['raw']) == stop-start == 20,
                    'unexplained bytes before LSDA')
            gap = dict(start=begin, length=stop-start, sites=other['sites'], sha256=sha(other['raw']))
    encoded = encode_fde(candidate, a, fde, cie, lsda)
    require(len(encoded) + fde == right['fde'], 'FDE extent')
    return (dict(left=left['start'], right=right['start'], cie=cie, fde=fde,
                 fde_sha256=sha(encoded), length=len(encoded),
                 cfa_padding_adjustment=len(candidate['cfa'])-len(frame['cfa']),
                 lsda=lsda, lsda_length=len(candidate['lsda'] or b''),
                 lsda_sha256=sha(candidate['lsda']) if lsda else None, preceding_table=gap),
            (candidate, encoded))


def predict(fill):
    inputs = base_inputs()
    v = View(inputs, fill)
    peers = {a: v.copies(b, [k for k, _, _ in fs]) for a, (b, fs) in inputs.items()}
    require(all(peers.values()) and all(not set(group).intersection(ALL) for group in peers.values()),
            'disjoint peer sets')
    r = Roles(v, peers)
    r.constants()
    r.helpers()
    r.maps()
    r.debug()
    external = dynamic(v)
    pilot = {}
    records, outputs = {}, {}
    for a, (code, fields) in inputs.items():
        row = units(r, a, code, fields)
        dest, selected = r.destinations(a)
        body = place(a, code, fields, dest)
        require({k: x[0] for k, x in field_map(body, a).items()} == dest, 'instruction destinations')
        links = bindings(v, row, fields, dest, external)
        info, rebuilt = unwind(v, row, peers[a], a)
        pilot[hex(a)] = {str(k): hex(x) for k, x in dest.items()}
        records[hex(a)] = dict(compiler=row['symbol'], unit=row['object'], group=row['group'],
                               sha256=sha(code), length=len(code), selected=selected, fields=links,
                               peers={hex(p): v.refs(p) for p in peers[a]}, unwind=info)
        outputs[a] = (body, dest, rebuilt)
    require(sha(canonical(pilot)) == PILOT, 'original pilot changed')
    plan = dict(node115_sha256=DIGEST, pilot_sha256=PILOT, records=records, witnesses=r.audit)
    return canonical(plan), outputs, canonical(pilot)


if __name__ == '__main__':
    for fill in (0, 0xcc):
        data, _, pilot = predict(fill)
        print(hex(fill), 'pilot', sha(pilot), 'projection', sha(data))

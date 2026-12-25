"""Predict from unlinked objects with sixteen bodies and unwind metadata removed."""
from bisect import bisect_left
import struct
from common import (ALL, ARC, DIGEST, PILOT, base_inputs, canonical, field_map, one, place,
                    require, sha, u, unpack_frame)
from blind import View
from families import Roles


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
            if rel['symbol'] in ('sdallocx', '_rjem_sdallocx'):
                require(item['binding'] == '0x635de30', 'sized deallocation')
                if rel['symbol'] == 'sdallocx':
                    item['model_role'] = '_rjem_sdallocx'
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


def unwind(v, row, a):
    i = v.image
    frame = unpack_frame(row['frame'])
    candidate = dict(frame, cfa=u.trimmed(frame['cfa']))
    # Select by compiler CIE content and bracketing surviving FDEs of that class.
    cie = one((c for c, ps in v.cie_starts.items() if ps[0] < a < ps[-1] and
               i.frame(ps[0])['cie'] == frame['cie']), 'CIE class')
    seq = v.cie_starts[cie]
    j = bisect_left(seq, a)
    left, right = map(i.frame, seq[j-1:j+1])
    fde = left['fde'] + len(i._record_bytes(left['fde']))
    tail_length = right['fde'] - fde - 16
    tail = candidate['cfa']
    require(tail_length in (len(tail), len(tail)+4), 'nonunique FDE gap')
    candidate['cfa'] = tail.ljust(tail_length, b'\0')
    lsda = None
    suffix = []
    if candidate['lsda']:
        require(left['lsda'] and right['lsda'] and not candidate['types'], 'LSDA bounds')
        # Always predict at the left boundary, before parsing any suffix.
        lsda = left['lsda_va'] + ((len(left['lsda'])+3) & -4)
        past = lsda + ((len(candidate['lsda'])+3) & -4)
        require(past <= right['lsda_va'], 'overlapping LSDA')
        if past < right['lsda_va']:
            require(a == ARC and right['lsda_va']-past == 132, 'unexpected suffix')
            # The immediately following 132 bytes consist of eight separate, aligned tables.
            # They validate an extent. Do not assign them to any function.
            stop = i._offset('.gcc_except_table', right['lsda_va'])
            while past < right['lsda_va']:
                begin = i._offset('.gcc_except_table', past)
                other = u.parse_lsda(i.data, begin, stop, lambda *_: None)
                size = len(other['raw'])
                require(not other['types'] and size in (12, 21), 'unexplained bytes after LSDA')
                suffix.append(dict(start=past, length=size, sites=other['sites'], sha256=sha(other['raw'])))
                past += (size+3) & -4
            require(past == right['lsda_va'] and len(suffix) == 8, 'LSDA suffix end')
    encoded = encode_fde(candidate, a, fde, cie, lsda)
    require(len(encoded) + fde == right['fde'], 'FDE extent')
    return (dict(left=left['start'], right=right['start'], cie=cie, fde=fde,
                 fde_sha256=sha(encoded), length=len(encoded),
                 cfa_padding_adjustment=len(candidate['cfa'])-len(frame['cfa']),
                 lsda=lsda, lsda_length=len(candidate['lsda'] or b''),
                 lsda_sha256=sha(candidate['lsda']) if lsda else None, following_tables=suffix),
            (candidate, encoded))


def predict(fill):
    inputs = base_inputs()
    v = View(inputs, fill)
    ext = dynamic(v)
    roles = Roles(v, inputs, ext)
    roles.constants()
    roles.debug()
    roles.init_and_insert()
    roles.serde()
    roles.tags()
    roles.task()
    roles.coverage()
    pilot, records, outputs = {}, {}, {}
    for a, (code, fields) in inputs.items():
        row = roles.units[a]
        dest = roles.dests[a]
        body = place(a, code, fields, dest)
        require({k:x[0] for k, x in field_map(body, a).items()} == dest, 'instruction destinations')
        links = bindings(v, row, fields, dest, ext)
        info, rebuilt = unwind(v, row, a)
        pilot[hex(a)] = {str(k):hex(x) for k, x in dest.items()}
        records[hex(a)] = dict(compiler=row['symbol'], unit=row['object'], group=row['group'],
                               sha256=sha(code), length=len(code), fields=links,
                               peers={hex(p):v.refs(p) for p in roles.peers[a]},
                               alternatives=roles.alts[a], unwind=info)
        outputs[a] = (body, dest, rebuilt)
    require(sha(canonical(pilot)) == PILOT, 'original pilot changed')
    plan = dict(node115_sha256=DIGEST, pilot_sha256=PILOT, records=records, witnesses=roles.audit)
    return canonical(plan), outputs, canonical(pilot)


if __name__ == '__main__':
    for fill in (0, 0xcc):
        data, _, pilot = predict(fill)
        print(hex(fill), 'pilot', sha(pilot), 'projection', sha(data))

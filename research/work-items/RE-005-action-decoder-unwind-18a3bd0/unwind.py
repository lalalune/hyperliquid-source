"""RE-005 #3912. Compare Rust decoder CIE/FDE bytes, LSDA paths and call sites."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-decoder-links-186c130'))
from place import SUBJECTS, compare, digest, encode, original, require, rust
import unwind_compare_115 as uw


def extract(directory):
    """Identify code before looking at unwind fields. Keep all matching definitions."""
    deps = directory/rust.TRIPLE/'release/deps'
    index = defaultdict(list)
    for a, r in SUBJECTS.items():
        index[r['symbol'], original(r)].append(a)
    shared, units = {}, {}
    for path in sorted(deps.glob('*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            units[path], data = rust.read_object(path)
            shared.update(data)
    for path, functions in units.items():
        hits = defaultdict(list)
        for name, body, fields in functions:
            for a in index.get((rust.short(name), body), []):
                refs = []
                for f, (k, v) in fields:
                    if k == 'symbol' and f['kind'] == rust.PC32 and v in shared:
                        k, v = shared[v](f['addend'])
                    refs.append([k, rust.short(v) if k == 'symbol' else v])
                if refs == SUBJECTS[a]['refers'] and [f for f, _ in fields] == SUBJECTS[a]['relocations']:
                    hits[name].append(a)
        if not hits:
            continue
        obj = uw.Object(path.read_bytes())
        sha = digest(obj.data)
        for names, sec, off, size in obj.functions():
            for name in names:
                for a in hits.get(name, []):
                    body, masks = obj.body(sec, off, size)
                    require(body == original(SUBJECTS[a]) and
                            masks == tuple((f['offset'], f['width']) for f in SUBJECTS[a]['relocations']),
                            'different object function')
                    frame = obj.frame(sec, off)
                    require(frame and frame['range'] == size, 'missing or partial FDE')
                    i, pos, end, (cie, _), back = obj._sites[sec, off]
                    rels = obj.relocations(i)
                    expected = {pos+8}
                    if frame['lsda'] is not None:
                        expected.add(pos+17)
                        table, at = obj.place(rels[pos+17])
                        require(not obj.relocations(table) and
                                obj.section(table)[at:at+len(frame['lsda'])] == frame['lsda'],
                                'LSDA requires relocation')
                        kind, sym, addend = rels[back+19]
                        require((kind, obj.symbol(sym), addend) == (2, 'DW.ref.rust_eh_personality', 0),
                                'unexpected personality reference')
                        slot, base = obj.place(rels[back+19])
                        kind, sym, addend = obj.relocations(slot)[base]
                        require((kind, obj.symbol(sym), addend) == (1, 'rust_eh_personality', 0),
                                'unexpected personality slot')
                    require({p for p in rels if pos <= p < end} == expected, 'extra FDE relocation')
                    yield dict(start=a, units=int(directory.name), object=path.name, sha256=sha,
                               symbol=name, text_sha256=digest(body), fde_offset=pos, cie_offset=back,
                               fde=obj.section(i)[pos:end].hex(), cie=cie.hex(),
                               lsda=frame['lsda'].hex() if frame['lsda'] else None,
                               personality=frame['personality'])


def collect(dirs):
    require(tuple(int(d.name) for d in dirs) == rust.UNITS, 'wrong build order')
    rows = [r for d in dirs for r in extract(d)]
    require({r['start'] for r in rows} == set(SUBJECTS), 'incomplete code selection')
    return rows


def place(row, t, slot):
    fde = bytearray.fromhex(row['fde'])
    cie = bytearray.fromhex(row['cie'])
    size, back, start, span = struct.unpack_from('<4I', fde)
    require(size+4 == len(fde) and back == row['fde_offset']+4-row['cie_offset'] and not start
            and span == t['end']-t['start'], 'bad object frame')
    struct.pack_into('<Ii', fde, 4, t['fde']+4-t['cie'], t['start']-t['fde']-8)
    if row['lsda'] is not None:
        require(fde[16:21] == b'\x04'+bytes(4) and cie[19:23] == bytes(4)
                and row['personality'] == 'rust_eh_personality' and slot, 'unexpected augmentation')
        struct.pack_into('<i', fde, 17, t['lsda']-t['fde']-17)
        struct.pack_into('<i', cie, 19, slot-t['cie']-19)
    else:
        require(fde[16] == 0 and slot is None and not row['personality'], 'unexpected CIE')
    return bytes(fde), bytes(cie)


def calls(body, sites):
    code = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0))
    ends = {i.address+i.size for i in code}
    require(sum(i.size for i in code) == len(body), 'incomplete function')
    boundaries = ends | {0}
    previous = 0
    for start, size, pad, action in sites:
        require(previous <= start and size and {start, start+size, pad} <= boundaries and pad < len(body),
                'invalid site boundary')
        previous = start+size
    result = []
    for ins in code:
        if ins.mnemonic == 'call':
            ip = ins.address+ins.size-1
            indices = [j for j, (s, n, _, _) in enumerate(sites) if s <= ip < s+n]
            result.append([ins.address, indices[0] if indices else None])
    return result


def flip(data, pos):
    return data[:pos]+bytes([data[pos] ^ 1])+data[pos+1:]


def check(rows):
    image = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(image.data, uw.TARGET_NAMES)
    groups = defaultdict(list)
    for i, row in enumerate(rows):
        groups[row['start']].append(i)
    require(set(groups) == set(SUBJECTS) and len(groups) == 104, 'different set of decoders')
    results, counts = [], Counter()
    for a, indices in sorted(groups.items()):
        t, r, frame = node.fdes[a], SUBJECTS[a], node.frame(a)
        body = original(r)
        require(t['end'] == r['end'] and
                compare(body, image.body(a), r['relocations'])['relocation_qualified'] and
                all(rust.refers(image, a, f['offset'], w) is not False
                    for f, w in zip(r['relocations'], r['refers'], strict=True)), 'code drift')
        fde = node._record_bytes(t['fde'])
        cie = node._record_bytes(t['cie'])
        slot = node.cies[t['cie']]['personality_slot']
        if slot is not None:
            require(image.pointers[slot] == 0x5cad7b0 and frame['personality'] == 'rust_eh_personality',
                    'unexpected personality')
        lsda = frame['lsda']
        if lsda is not None:
            require(not any(frame['types']) and image.at(t['lsda'], len(lsda)) == lsda,
                    'relocated exception type')
        statuses = defaultdict(list)
        for idx in indices:
            row = rows[idx]
            require(row['text_sha256'] == digest(body) and rust.short(row['symbol']) == r['symbol'],
                    'unbound object')
            linked, shared = place(row, t, slot)
            require(shared == cie, 'CIE mismatch')
            table = bytes.fromhex(row['lsda']) if row['lsda'] else None
            if linked == fde and table == lsda:
                key = 'equal'
            elif linked[4:16] == fde[4:16] and uw.trimmed(linked[16:]) == uw.trimmed(fde[16:]) and table == lsda:
                key = 'padding'
            else:
                key = 'different'
            statuses[key].append(idx)
            counts[key] += 1
        require(statuses.get('equal'), 'no exact frame')
        # Challenge the exact comparison with changed placements and one changed CFA opcode.
        witness = rows[statuses['equal'][0]]
        for field in ['start', 'cie'] + (['lsda'] if lsda is not None else []):
            bad = dict(t)
            bad[field] += 1
            if field == 'start':
                bad['end'] += 1
            require(place(witness, bad, slot)[0] != fde, 'address change survived')
            counts['negative_controls'] += 1
        linked, shared = place(witness, t, slot)
        require(flip(linked, 12) != fde and flip(linked, 17+linked[16]) != fde and
                flip(shared, 8) != cie, 'range, CFA or CIE change survived')
        counts['negative_controls'] += 3
        if lsda is not None:
            require(place(witness, t, slot+8)[1] != cie and
                    flip(bytes.fromhex(witness['lsda']), 1) != lsda, 'slot or table change survived')
            counts['negative_controls'] += 2
        sites = frame['sites'] or []
        edges = calls(body, sites)
        missing = []
        if lsda is not None:
            require(frame['filters'] in ({}, {1: (-1,)}), 'unexpected action')
            for off, index in edges:
                if index is None:
                    # Expose holes separately. A missing row is distinct from an explicit zero pad.
                    at = off+2
                    ref, = [w for f, w in zip(r['relocations'], r['refers'], strict=True)
                            if f['offset'] == at and f['kind'] == rust.GOTPCREL]
                    got = image.operand(a, at)
                    require(body[off:at] == b'\xff\x15' and ref[0] == 'symbol' and
                            ((ref[1] == '_rjem_sdallocx' and got == 0x64df4a0) or
                             (ref[1].endswith('panic_in_cleanup') and got == 0x64df4c0)), 'unknown gap')
                    missing.append([off, ref[1], got, image.pointers[got]])
                    counts['outside_table'] += 1
                else:
                    _, _, pad, action = sites[index]
                    counts['action' if action else 'cleanup' if pad else 'zero_pad'] += 1
            counts['lsdas'] += 1
            counts['lsda_bytes'] += len(lsda)
            counts['sites'] += len(sites)
        counts['target_fdes'] += 1
        counts['fde_bytes'] += len(fde)
        counts['text_bytes'] += len(body)
        results.append(dict(**t, objects=statuses, slot=slot, raw_fde=fde.hex(), raw_cie=cie.hex(),
                            raw_lsda=lsda.hex() if lsda else None, sites=sites, filters=frame['filters'],
                            calls=edges, gaps=missing))
    require(counts['equal'] == 794 and counts['padding'] == 2 and not counts['different'],
            'changed alternative results')
    twins = defaultdict(list)
    for a, r in sorted(SUBJECTS.items()):
        twins[digest(original(r))].append(dict(start=a, target=digest(image.body(a)),
                                              symbol=r['symbol'], references=digest(encode(r['refers']))))
    counts['distinct_unlinked_bodies'] = len(twins)
    counts['distinct_target_bodies'] = len({x['target'] for group in twins.values() for x in group})
    require(len(twins) == 100 and all(len(g) <= 2 for g in twins.values()), 'changed body reuse')
    print(json.dumps(counts, sort_keys=True))
    print([(hex(x['start']),list(x['objects'])) for x in results if set(x['objects']) != {'equal'}])
    return dict(target_sha256=rust.SHA, summary=counts,
                repeated_bodies={k: v for k, v in twins.items() if len(v) > 1}, records=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', nargs=5, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    src = HERE/'objects.json'
    rows = collect(args.objects) if args.objects else json.loads(src.read_bytes())
    result = check(rows)
    for path, data in [(src, rows), (HERE/'comparison.json', result)]:
        if args.write:
            require(args.objects, 'generation requires objects')
            path.write_bytes(encode(data))
        else:
            require(path.read_bytes() == encode(data), 'changed '+path.name)
    print(rust.SHA, digest(encode(result)))

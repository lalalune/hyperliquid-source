"""Compare Unvalidated serializers including the cleanup pads and exception tables."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-writer-frames-2406120'))
from place import frames, links, rust, require, compare, digest, extract

STARTS = {0x25d4cb0, 0x25d4db0, 0x25d4eb0, 0x25d4fb0}
links.ROWS = {r['start']: r for r in links.ARCHIVE if r['start'] in STARTS}
links.BUILDS = [('DEFAULT2', '', 2), ('DEFAULT3', '', 3)]


def augment(obj, path):
    raw = path.read_bytes()
    require(digest(raw) == obj['sha256'], 'object changed')
    sections = rust.sections(raw)
    parts = {s['name']: raw[s['offset']:s['offset']+s['size']] for s in sections if s['type'] != 8}
    symbols = list(struct.iter_unpack('<IBBHQQ', parts['.symtab']))
    strings = parts['.strtab']
    offsets = {obj['fde_offset'] + 17: 'lsda', obj['cie_offset'] + 19: 'personality'}
    for at, info, addend in rust.rows(parts['.rela.eh_frame']):
        if at not in offsets:
            continue
        role = offsets.pop(at)
        idx, _, _, sec, value, _ = symbols[info >> 32]
        label = strings[idx:strings.index(b'\0', idx)].decode()
        section = sections[sec]['name']
        require(info & 0xffffffff == 2 and addend == value == 0, 'expected section PC32 + 0')
        if role == 'lsda':
            require(section.startswith('.gcc_except_table.') and '.rela' + section not in parts,
                    'unexpected exception data')
            obj['table'] = parts[section].hex()
        else:
            require(label == 'DW.ref.rust_eh_personality', 'unexpected personality')
        obj[role + '_relocation'] = [at, info & 0xffffffff, addend, label, section]
    require(not offsets, 'missing PC32')


def plans(options, image):
    pool = defaultdict(list)
    roles = {}
    for a, r in links.ROWS.items():
        for f, keys in zip(r['relocations'], links.keys(r, options[str(a)]), strict=True):
            site = a, f['offset']
            roles[site] = keys
            for key in keys:
                pool[key].append(site)
    result = {}
    for (a, off), keys in roles.items():
        witnesses = sorted({s for k in keys for s in pool[k] if s[0] != a})
        dests = {image.operand(*s) for s in witnesses}
        result[a, off] = (next(iter(dests)) if len(dests) == 1 else None, witnesses)
    return result


def check_frame(image, obj, frame):
    va, cie, lsda = frame['fde'], frame['cie'], frame['lsda']
    require(obj['cie'] == '1c00000000000000017a504c5200017810079b000000001b1b0c070890010000',
            'wrong source CIE')
    c = bytes.fromhex(obj['cie'])
    t = frames.record(image.at(cie, 64), 0)
    require(t[:19] == c[:19] and t[23:] == c[23:], 'CIE outside personality field')
    linked = bytearray(frames.place(obj, va, cie, frame['start']))
    require(linked[16:21] == b'\x04\0\0\0\0', 'unexpected augmentation')
    struct.pack_into('<i', linked, 17, lsda - va - 17)
    target = frames.record(image.at(va, 128), 0)
    table = bytes.fromhex(obj['table'])
    require(linked == target and frames.word(linked, 12) == frame['end'] - frame['start'], 'FDE')
    require(table[:2] == b'\xff\x9b' and len(table) == table[2] + 7
            and table == image.at(lsda, len(table)), f'LSDA bytes or extent {len(table)} {table.hex()}')
    for pos in [4, 8, 12, 17, 21]:
        damaged = bytearray(linked)
        damaged[pos] ^= 1
        require(damaged != target, 'frame mutation')
    require(table != image.at(lsda + 1, len(table)), 'LSDA shift')
    return dict(raw_fde=target.hex(), raw_cie=t.hex(), personality_slot=image.operand(cie, 19),
                raw_lsda=table.hex())


def measure(symbols, objects):
    image = rust.Image(rust.NODE.read_bytes())
    entries = {r['start']: r for r in rust.eh_frame_records(image.data)[1] if r['start'] in STARTS}
    require(entries.keys() == set(map(int, symbols)) == STARTS and not STARTS & rust.reused(links.ARCHIVE),
            'missing or reused')
    predictions = plans(symbols, image)
    report, buf = [], bytearray()
    for a, frame in sorted(entries.items()):
        r = links.ROWS[a]
        ids = [i for i, obj in enumerate(objects) if obj['start'] == a]
        require({(objects[i]['build'], objects[i]['symbol']) for i in ids} ==
                {(b, n) for b, n, _ in symbols[str(a)]}, 'object alternatives')
        checks = [check_frame(image, objects[i], frame) for i in ids]
        require(checks and all(x == checks[0] for x in checks), 'unwind alternatives')
        code = bytearray(links.original(r))
        target = image.body(a)
        before = compare(code, target, r['relocations'])
        require(frame['end'] == r['end'] and before['relocation_qualified'], 'wrong body')
        residual, fields = [], []
        for f, ref in zip(r['relocations'], r['refers'], strict=True):
            off = f['offset']
            dest, witnesses = predictions[a, off]
            require(rust.refers(image, a, off, ref) is not False and f['width'] == 4 and
                    f['addend'] == -4 and code[off:off+4] == bytes(4), 'invalid reference')
            actual = image.operand(a, off)
            if dest is None:
                residual.append(f)
            else:
                require(dest == actual, 'refuted peer')
                struct.pack_into('<i', code, off, dest - a - off - 4)
                require(struct.pack('<i', dest - a - off - 3) != target[off:off+4], 'shift survived')
            fields.append(dict(offset=off, predicted=dest, actual=actual, peers=witnesses))
        after = compare(code, target, residual)
        require(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes']
                and not compare(bytes([code[0]^1]) + code[1:], target, residual)['relocation_qualified'],
                'text comparison or opcode control')
        report.append(dict(**frame, **checks[0], objects=ids, fields=fields, relocations=residual,
                           symbol=r['symbol'], source_offset=len(buf), source_body_sha256=digest(code),
                           unlinked_sha256=r['source_body_sha256'], target_body_sha256=digest(target),
                           before=before, after=after))
        buf.extend(code)
    summary = dict(alternatives=len(objects), text=len(buf), frames=sum(len(x['raw_fde'])//2 for x in report),
                   tables=sum(len(x['raw_lsda'])//2 for x in report), frame_controls=6*len(objects),
                   equal=[sum(x[k]['raw_equal_bytes'] for x in report) for k in ('before','after')],
                   placed=sum(len(x['fields'])-len(x['relocations']) for x in report),
                   remaining=sum(len(x['relocations']) for x in report))
    return dict(target_sha256=rust.SHA, summary=summary, records=report), bytes(buf)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--build', type=Path)
    group.add_argument('--objects', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    dirs = args.objects
    if args.build:
        built = links.compile_sources(args.build)
        dirs = [args.build / cfg for cfg, _, _ in links.BUILDS]
    if dirs:
        symbols = extract(dirs)
        require(not args.build or built == symbols, 'build extraction')
        frames.SYMS = symbols
        paths = {d.name:d for d in dirs}
        objects = frames.collect(dirs)
        for obj in objects:
            augment(obj, paths[obj['build']] / rust.TRIPLE / 'release/deps' / obj['object'])
    else:
        symbols, objects = [json.loads((HERE / name).read_bytes()) for name in ('symbols.json','objects.json')]
    doc, buf = measure(symbols, objects)
    for name, data in [('symbols.json', links.encode(symbols)), ('objects.json', links.encode(objects)),
                       ('comparison.json', links.encode(doc)), ('placed.bin', buf)]:
        path = HERE / name
        if args.write:
            require(dirs, 'expected objects')
            path.write_bytes(data)
        require(path.read_bytes() == data, 'changed ' + name)
        print(name, digest(data))
    print(rust.SHA, doc['summary'])

"""RE-001 #3906. Place the tracing cleanup family without reading its measured operands."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize
from foundation_lsda_call_site import decode_lsda, walk_eh_frame

WORKER = HERE.with_name('RE-001-node115-foundation-worker')
NAMES = {
    35: '69drop_in_place$LT$core..option..Option$LT$tracing..span..Inner',
    123: '40drop_in_place$LT$tracing..span..Span',
    149: '202drop_in_place$LT$tracing..instrument..Instrumented',
    305: '7tracing10instrument1_94_',
}
CALLEES = {
    **{str(size): name for size, name in NAMES.items()},
    'panic': '16panic_in_cleanup', 'arc': '9drop_slow',
    'free': '_rjem_sdallocx', 'resume': '_Unwind_Resume',
}
COUNTS = {35: 25, 123: 24, 149: 5, 305: 1}
# Independently linked functions, outside all four templates. Require the
# whole registered body as well as the inverse .rela.dyn slot in .got.
LINKS = {
    'arc': (0x5cffff0, 152, '984db2905fb4f78a7ac3155dd7542510fe452eee325949a29703e50c94284899'),
    'panic': (0x1680cab, 20, '7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7'),
    'free': (0x635de30, 165, '714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61'),
}


def compiler_frame(obj, section, cleanup, size):
    """Keep CFI and padding, remove only the CIE back-reference and RELA fields."""
    data = obj.data['.eh_frame']
    rels = list(obj.operands('.eh_frame'))
    pos, = [p for p, _, _, (_, sec, _) in rels if sec == section]
    start = pos - 8
    length, backref = struct.unpack_from('<II', data, start)
    cie = start + 4 - backref
    cie_length, = struct.unpack_from('<I', data, cie)
    f = bytearray(data[start:start+length+4])
    c = data[cie:cie+cie_length+4]
    require(struct.unpack_from('<I', f, 12)[0] == size, 'compiler FDE range')

    def fields(offset, n):
        return [(p-offset, k, add, sec, value) for p, k, add, (_, sec, value) in rels
                if offset <= p < offset+n]

    expected = [(8, 2, 0, section, 0)]
    personality = []
    if size != 35:
        expected.append((17, 2, 0, cleanup, 0))
        personality.append((19, 2, 0, '.data.DW.ref.rust_eh_personality', 0))
    require(fields(start, len(f)) == expected and fields(cie, len(c)) == personality,
            'compiler frame relocations')
    require(all(f[p:p+4] == bytes(4) for p, *_ in expected)
            and all(c[p:p+4] == bytes(4) for p, *_ in personality), 'compiler PC32 fields')
    f[4:8] = bytes(4)
    return dict(fde=f.hex(), cie=c.hex())


def extract(directory):
    """Read the worker's ThinLTO ET_REL sections. No executable is run."""
    functions = runpy.run_path(str(WORKER / 'verify.py'))['functions']
    index, _ = functions(directory)
    templates, copies = {}, {}
    for size, tag in NAMES.items():
        copies[size] = 0
        for symbol, items in index.items():
            if tag not in symbol:
                continue
            for obj, section in items:
                code = obj.data[section]
                require(len(code) == size, 'compiler function size')
                cleanup = section.replace('.text.', '.gcc_except_table.')
                lsda = obj.data.get(cleanup, b'')
                require(bool(lsda) == (size != 35), 'compiler LSDA present')
                if lsda:
                    require(not list(obj.operands(cleanup)), 'unresolved LSDA')
                fields = []
                for pos, kind, addend, (name, _, offset) in obj.operands(section):
                    label, = [key for key, marker in CALLEES.items() if marker in name]
                    require(offset == 0 and addend == -4 and kind == (9 if label in LINKS else 4),
                            'unexpected RELA operands')
                    require(code[pos:pos+4] == bytes(4), 'nonzero compiler field')
                    fields.append(dict(offset=pos, kind=kind, addend=addend, callee=label))
                row = dict(code=code.hex(), lsda=lsda.hex(), fields=fields,
                           **compiler_frame(obj, section, cleanup, size))
                require(templates.setdefault(str(size), row) == row, 'compiler copies differ')
                copies[size] += 1
    require(set(templates) == set(map(str, NAMES)), 'missing compiler template')
    require(copies == {35: 5, 123: 5, 149: 5, 305: 1}, 'incomplete compiler build')
    print('Compiler copies', copies)
    return templates


def read(im, address, length):
    off = im.offset(address)
    return im.blob[off:off+length]


def section(im, name):
    s = im.named[name]
    return im.blob[s['offset']:s['offset']+s['size']], s['address']


def imported_resume(im):
    rel, _ = section(im, '.rela.plt')
    syms, _ = section(im, '.dynsym')
    names, _ = section(im, '.dynstr')
    slots = []
    for slot, info, addend in struct.iter_unpack('<QQq', rel):
        start, = struct.unpack_from('<I', syms, (info >> 32)*24)
        if names[start:names.index(b'\0', start)] == b'_Unwind_Resume':
            require((info & 0xffffffff, addend) == (7, 0), 'PLT jump slot')
            slots.append(slot)
    slot, = slots
    code, base = section(im, '.plt')
    stubs = [base + off for off in range(0, len(code), 16)
             if code[off:off+2] == b'\xff\x25'
             and base + off + 6 + struct.unpack_from('<i', code, off+2)[0] == slot]
    stub, = stubs
    return slot, stub


def external(im):
    got = im.named['.got']
    g = got['address']
    slots = {}
    for key, (a, size, sha) in LINKS.items():
        require(im.exact_fde(a) == (a, a+size) and digest(read(im, a, size)) == sha, key)
        slots[key], = [s for s, value in im.relative().items()
                       if value == a and g <= s <= g + got['size'] - 8]
    resume_slot, slots['resume'] = imported_resume(im)
    return slots, resume_slot


def search(im, templates):
    # Match only spans *between* compiler relocation fields. No field bytes
    # participate, even when identifying the function to which a call leads.
    pieces = {}
    for n in NAMES:
        t = templates[str(n)]
        raw = bytes.fromhex(t['code'])
        require(len(raw) == n, 'template length')
        spans = []
        start = 0
        for rel in t['fields']:
            require(rel['kind'] == (9 if rel['callee'] in LINKS else 4)
                    and rel['addend'] == -4, 'invalid RELA')
            end = rel['offset']
            require(start <= end <= n-4 and raw[end:end+4] == bytes(4), 'compiler field')
            spans.append((start, raw[start:end]))
            start = end + 4
        if start < n:
            spans.append((start, raw[start:]))
        pieces[n] = spans
    matches = {n: [] for n in NAMES}
    text = im.named['.text']
    lo = text['address']
    for a in im.starts:
        n = im.fde_ends[a] - a
        if n not in pieces or not lo <= a <= lo + text['size'] - n:
            continue
        if all(read(im, a+p, len(part)) == part for p, part in pieces[n]):
            matches[n].append(a)
    require({n: len(v) for n, v in matches.items()} == COUNTS, 'template census')
    return matches


def successor(address, starts):
    """The first following matching section in the linked order."""
    return next(x for x in starts if x > address)


def predict(im, templates):
    starts = search(im, templates)
    slots, resume_slot = external(im)
    instrumented, = starts[305]
    out = []
    for size, addresses in starts.items():
        t = templates[str(size)]
        for a in addresses:
            dest = dict(slots)
            if size == 149:
                dest['305'] = instrumented
                dest['123'] = successor(a, starts[123])
            if size in (123, 149):
                dest['35'] = successor(dest.get('123', a), starts[35])
            linked = bytearray.fromhex(t['code'])
            ops = []
            for rel in t['fields']:
                pos = rel['offset']
                dst = dest[rel['callee']]
                disp = dst + rel['addend'] - (a + pos)
                struct.pack_into('<i', linked, pos, disp)
                ops.append(dict(**rel, destination=dst, displacement=disp))
            out.append((a, bytes(linked), ops))
    return sorted(out), resume_slot


def personality_slot(im):
    # RE-002-node115-std-vtable-link independently binds rust_eh_personality.
    a, size = 0x5cad7b0, 1439
    sha = 'fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677'
    require(im.exact_fde(a) == (a, a+size) and digest(read(im, a, size)) == sha,
            'personality body')
    slot, = [s for s, value in im.relative().items() if value == a]
    data = im.named['.data']
    require(data['address'] <= slot <= data['address'] + data['size'] - 8,
            'personality slot')
    return slot


def check_frame(im, a, t, frame, cie, base, slot):
    n = len(bytes.fromhex(t['code']))
    lsda = bytes.fromhex(t['lsda'])
    require(frame['range'] == n and frame['entry'] == a, 'FDE extent')
    f = bytearray.fromhex(t['fde'])
    c = bytearray.fromhex(t['cie'])
    fv = base + frame['record_offset']
    cv = base + frame['cie_record_offset']
    struct.pack_into('<Ii', f, 4, fv + 4 - cv, a - (fv + 8))
    result = dict(fde_va=fv, cie_va=cv, lsda_va=None)
    if lsda:
        pointer = frame['lsda']
        require(pointer and not pointer['indirect'], 'expected LSDA pointer')
        address = pointer['value']
        gcc = im.named['.gcc_except_table']
        require(gcc['address'] <= address <= gcc['address'] + gcc['size'] - len(lsda),
                'LSDA bounds')
        require(read(im, address, len(lsda)) == lsda, 'LSDA bytes')
        sites = decode_lsda(lsda, 0, 0)['call_sites']
        for s in sites:
            require(s['start_offset'] + s['byte_length'] <= n
                    and int(s['landing_pad'], 16) < n, 'call-site bounds')
        result.update(lsda_va=address, call_sites=sites)
        struct.pack_into('<i', f, 17, address - (fv + 17))
        person = cie['personality']
        require(person and person['indirect'] and person['value'] == slot,
                'indirect personality')
        result.update(personality_slot=slot, personality=im.relative()[slot])
        struct.pack_into('<i', c, 19, slot - (cv + 19))
    else:
        require(frame['lsda'] is None and cie['personality'] is None, 'unexpected LSDA')
    require(f.hex() == frame['record_bytes_hex'], 'FDE or CFI differs')
    require(c.hex() == cie['record_bytes_hex'], 'CIE differs')
    return result


def compiler_bytes(templates):
    return b''.join(bytes.fromhex(templates[str(n)]['code']) for n in NAMES)


def measure(im, templates):
    proposed, slot = predict(im, templates)
    eh, base = section(im, '.eh_frame')
    cies, fdes = walk_eh_frame(eh, base)
    person = personality_slot(im)
    wanted = {a for a, _, _ in proposed}
    frames = {}
    for row in fdes:
        a = row['entry']
        if a in wanted:
            require(a not in frames, 'duplicate frame')
            frames[a] = row
    records = []
    placed = bytearray()
    for a, linked, ops in proposed:
        n = len(linked)
        target = read(im, a, n)
        require(target == linked, f'linked code differs at {a:#x}')
        t = templates[str(n)]
        raw = bytes.fromhex(t['code'])
        f = frames[a]
        unwind = check_frame(im, a, t, f, cies[f['cie_record_offset']], base, person)
        records.append(dict(start=a, end=a+n, source_offset=sum(k for k in NAMES if k < n),
                            placed_offset=len(placed),
                            source_body_sha256=digest(raw), target_body_sha256=digest(target),
                            placed_body_sha256=digest(linked), unlinked=compare(raw, target, ops),
                            operands=ops, unwind=unwind))
        placed.extend(linked)
    stats = summarize([r['unlinked'] for r in records])
    tables = [r for r in records if r['unwind']['lsda_va'] is not None]
    require(len({r['unwind']['lsda_va'] for r in tables}) == len(tables), 'shared LSDA')
    counts = dict(operands=sum(len(r['operands']) for r in records),
                  tables=len(tables), table_bytes=sum(len(bytes.fromhex(
                      templates[str(r['end']-r['start'])]['lsda'])) for r in tables),
                  call_sites=sum(len(r['unwind']['call_sites']) for r in tables))
    print('Unlinked', stats)
    print('Predicted placements', len(records), 'exact FDE bodies,', len(placed), 'bytes', counts)
    return dict(target_sha256=SHA256, resume_slot=slot, unlinked=stats,
                **counts, placements=records), bytes(placed)


EXPECTED_OFFLINE_LOG_EXACT = ['Thu Dec 17 10:42:38 UTC 2026', '209ea4ebace0093371b260079e30df4a66ccceda', 'Linux x86_64', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'Python 3.14.10', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'Build a', '    Finished `release` profile [optimized] target(s) in 36.62s', '    Finished `release` profile [optimized] target(s) in 2m 07s', '    Finished `release` profile [optimized] target(s) in 3.57s', 'Compiler copies {35: 5, 123: 5, 149: 5, 305: 1}', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Unlinked {'bytes': 4877, 'raw_equal_bytes': 4317, 'relocation_bytes': 640, 'non_relocation_bytes': 4237, 'equal_non_relocation_bytes': 4237, 'windows': 55, 'raw_equal_windows': 0, 'relocation_qualified_windows': 55}", "Predicted placements 55 exact FDE bodies, 4877 bytes {'operands': 160, 'tables': 30, 'table_bytes': 908, 'call_sites': 131}", 'Build b', '    Finished `release` profile [optimized] target(s) in 46.15s', '    Finished `release` profile [optimized] target(s) in 3m 27s', '    Finished `release` profile [optimized] target(s) in 7.99s', 'Compiler copies {35: 5, 123: 5, 149: 5, 305: 1}', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Unlinked {'bytes': 4877, 'raw_equal_bytes': 4317, 'relocation_bytes': 640, 'non_relocation_bytes': 4237, 'equal_non_relocation_bytes': 4237, 'windows': 55, 'raw_equal_windows': 0, 'relocation_qualified_windows': 55}", "Predicted placements 55 exact FDE bodies, 4877 bytes {'operands': 160, 'tables': 30, 'table_bytes': 908, 'call_sites': 131}", 'eab7e1003de2761e025844d8f0d7b39b293f5b457c3aa84e4bd12dcfa52a2b94  research/work-items/RE-001-node115-worker-span-cleanup/templates.json', 'a0b061d63042675e6934ff6cf532581ec24ca120b554e0f00a38b339fb292e01  research/work-items/RE-001-node115-worker-span-cleanup/compiler.bin', '21d8a159fabba6f41817a6040d9908b656a76c08e94c629664855134fcc6468a  research/work-items/RE-001-node115-worker-span-cleanup/records.json', '734a387c0abe4da6fac985ef1cdb97033bb54df0add308dbe44401e166dc184d  research/work-items/RE-001-node115-worker-span-cleanup/placed.bin', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Unlinked {'bytes': 4877, 'raw_equal_bytes': 4317, 'relocation_bytes': 640, 'non_relocation_bytes': 4237, 'equal_non_relocation_bytes': 4237, 'windows': 55, 'raw_equal_windows': 0, 'relocation_qualified_windows': 55}", "Predicted placements 55 exact FDE bodies, 4877 bytes {'operands': 160, 'tables': 30, 'table_bytes': 908, 'call_sites': 131}", '........                                                                 [100%]', '8 passed in 5.54s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    if args.save and not args.objects:
        parser.error('saving requires fresh worker objects')
    archived = HERE / 'templates.json'
    templates = extract(args.objects) if args.objects else json.loads(archived.read_text())
    print('Node #115', SHA256)
    report, placed = measure(load_image(), templates)
    for name, data in [('templates.json', templates), ('compiler.bin', compiler_bytes(templates)),
                       ('records.json', report), ('placed.bin', placed)]:
        file = HERE / name
        if not isinstance(data, bytes):
            data = (json.dumps(data, indent=2) + '\n').encode()
        if args.save:
            file.write_bytes(data)
        else:
            require(file.read_bytes() == data, f'{name} differs')


if __name__ == '__main__':
    main()

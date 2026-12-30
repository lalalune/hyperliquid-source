"""RE-001 #3906. Check the borrowed key projection and its iterator and reserve helpers."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT)
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-foundation-reserve-keys-'
A, NEXT, RESERVE, GROW = 0x2373760, 0x238aaf0, 0x231e050, 0x231dc90
MALLOC, ERROR, FREE, RESUME = 0x64df480, 0x64df498, 0x64df4a0, 0x63f0a50
CLASS, BUILD, UNWRAP = 0x64e4ec8, 0x64e5080, 0x64df830
GOT = {MALLOC: 0x6355830, ERROR: 0x141e264, FREE: 0x635de30,
       CLASS: 0x3c07600, BUILD: 0x2f0f3b0, UNWRAP: 0x1680c10}
LOCS = {0x642fbc0: (534, 47), 0x642e318: (161, 36)}
NAVIGATE = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
CALLERS = {A: (0x2cfcc30, 0x2cfcc79)}
EDGES = {
    A: (1264, [(99, NEXT), (138, CLASS), (161, BUILD), (433, ERROR), (450, MALLOC), (472, ERROR),
               (771, RESERVE), (982, NEXT), (1017, CLASS), (1047, BUILD), (1252, FREE), (1260, RESUME)]),
    NEXT: (551, [(524, 0x642fbc0), (530, UNWRAP), (539, 0x642e318), (545, UNWRAP)]),
    RESERVE: (142, [(19, ERROR), (96, GROW), (138, ERROR)]),
}
ROLES = {
    A: ('21spec_from_iter_nested', '18SpecFromIterNested', '3map3Map', '6l1_map4Itery',
        '7Payload', '7project', '9from_iter'),
    NEXT: ('5alloc11collections5btree3map', '4Itery', '11MaybeUninityEj16_', '8Iterator4next'),
    RESERVE: ('5alloc7raw_vec', '11RawVecInner', '7reserve21do_reserve_and_handle'),
    GROW: ('5alloc7raw_vec', '11RawVecInner11finish_grow'),
}
EXTERNAL = {
    MALLOC: '_rjem_malloc', FREE: '_rjem_sdallocx', RESUME: '_Unwind_Resume',
    ERROR: '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error',
    UNWRAP: '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed',
    CLASS: 'classify', BUILD: 'build_row',
}
PROFILES = {'collector': (A, NEXT), 'default': (RESERVE,)}
EXCEPTIONS = {A: (84, 24), NEXT: (40, 16)}


def matches(dest, name):
    if dest in EXTERNAL:
        return name == EXTERNAL[dest]
    if dest in LOCS:
        return name.startswith('anon.')
    return name.startswith('_R') and all(part in name for part in ROLES[dest])


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fields(ops):
    return [dict(offset=x, width=4, kind=k, addend=d) for x, k, d, _ in ops]


def rel32(body, start, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


def validate(start, body, ops, raw, symbols):
    n, edges = EDGES[start]
    check(n == len(body) == len(raw) and len(ops) == len(edges), 'extent')
    last = 0
    for (x, k, add, name), (off, dest) in zip(ops, edges, strict=True):
        expected = 2 if dest in LOCS else 9 if dest in GOT else 4
        check((x, k, add) == (off, expected, -4), 'RELA metadata')
        check(matches(dest, name) and symbols.setdefault(dest, name) == name, 'symbol binding')
        opcode = bytes.fromhex({2: '488d3d', 9: 'ff15', 4: 'e8'}[k])
        check(body[x-len(opcode):x] == opcode and body[x:x+4] == bytes(4), 'object operand')
        check(body[last:x] == raw[last:x] and rel32(raw, start, x) == dest, 'body or displacement')
        last = x + 4
    check(body[last:] == raw[last:], 'tail')


def build_delta(records, bodies_sha, census_sha):
    check([r['start'] for r in records] == list(CALLERS), 'collector order')
    info, code = (str(PACKET / name) for name in ('census.json', 'bodies.bin'))
    windows = []
    for i, record in enumerate(records):
        start = record['start']
        size = EDGES[start][0]
        check(record['end'] == start+size and record['comparison']['relocation_qualified'], 'registration')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), start=start, end=start+size, target='node115',
            label=f'alloc Vec::from_iter projecting borrowed L1Map reserve keys into 104-byte rows ({start:#x})',
            component='foundation', dependency='rust-alloc',
            source_kind='rustc 1.95.0 sysroot-crate rebuild', evidence=info,
            target_body_sha256=record['target_body_sha256'],
            source=dict(path=code, encoding='binary', offset=record['source_offset'], length=size,
                        body_sha256=record['source_body_sha256']),
            relocations=dict(path=info, pointer=['records', i, 'relocations']),
            boundary_basis='Complete #115 .text FDE and post-ThinLTO STT_FUNC, caller, CFI, LSDA and callbacks'))
    return dict(evidence_sha256={info: census_sha, code: bodies_sha}, windows=windows)


def extract_unwind(obj, fn):
    symbol, _, _, section, _ = fn
    eh, = (i for i, s in enumerate(obj.sections) if s.name == '.eh_frame')
    refs, data = obj.relocs[eh], obj.bytes(eh)
    pos, = [p-8 for p, (kind, s, add) in refs.items() if (kind, s['st_shndx'], add) == (2, section, 0)]
    if data[pos+16] == 0:
        length = 4+struct.unpack_from('<I', data, pos)[0]
        return dict(fde=data[pos:pos+length].hex())
    k, s, d = refs[pos+17]
    ls = s['st_shndx']
    check((k, d, obj.sections[ls].name) == (2, 0, '.gcc_except_table.' + symbol)
          and not obj.relocs.get(ls), 'LSDA reference')
    c = pos+4-struct.unpack_from('<I', data, pos+4)[0]
    k, s, d = refs[c+19]
    slot = s['st_shndx']
    check((k, d, obj.sections[slot].name) == (2, 0, '.data.DW.ref.rust_eh_personality'), 'CIE')
    (x, (kind, s, add)), = obj.relocs[slot].items()
    check((x, kind, s.name, add) == (0, 1, 'rust_eh_personality', 0), 'personality')

    def frame(offset):
        return data[offset:offset+4+struct.unpack_from('<I', data, offset)[0]].hex()

    return dict(cie=frame(c), fde=frame(pos), lsda=obj.bytes(ls).hex())


def unwind(t, start, frame, obj):
    if start == RESERVE:
        compiled = bytes.fromhex(obj['fde'])
        target = t.read(frame['fde'], 44)
        check(len(compiled) == 44 and target[:4] == compiled[:4] and target[12:] == compiled[12:]
              and compiled[8:12] == bytes(4), 'reserve frame')
        back, initial = struct.unpack_from('<Ii', target, 4)
        check(frame['fde']+4-back == frame['cie'] and frame['fde']+8+initial == start, 'reserve links')
        return dict(fde=target.hex())
    nf, nl = EXCEPTIONS[start]
    cie, fde, lsda = (bytes.fromhex(obj[k]) for k in ('cie', 'fde', 'lsda'))
    c, f, l = (frame[k] for k in ('cie', 'fde', 'lsda'))
    tc, tf = t.read(c, 32), t.read(f, nf)
    check(len(cie) == 32 and cie[9:14] == b'zPLR\0' and cie[18:23] == b'\x9b'+bytes(4), 'CIE size')
    slot = c+19+struct.unpack_from('<i', tc, 19)[0]
    check(tc[:19] == cie[:19] and tc[23:] == cie[23:] and slot == 0x64efa28
          and t.rel[slot] == 0x5cad7b0, 'CIE bytes')
    check(len(fde) == nf and fde[:4] == tf[:4] == struct.pack('<I', nf-4)
          and fde[8:12] == fde[17:21] == bytes(4) and fde[12:17] == tf[12:17] == struct.pack('<IB', EDGES[start][0], 4)
          and fde[21:] == tf[21:], 'CFI program')
    back, initial = struct.unpack_from('<Ii', tf, 4)
    check(f+4-back == c and f+8+initial == start and f+17+struct.unpack_from('<i', tf, 17)[0] == l,
          'FDE links')
    check(len(lsda) == nl and lsda == t.read(l, len(lsda)), 'LSDA')
    return dict(cie=tc.hex(), fde=tf.hex(), lsda=lsda.hex())


def reject(func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise ValueError('accepted corruption')


def capture(objects, start):
    (filename, obj, fn), = [(n, o, f) for n, o in objects.items() for f in o.funcs
                            if matches(start, f[0])]
    name, body, refs, sec, offset = fn
    check(offset == 0 and obj.bytes(sec) == body, 'section extent')
    ops, locations = [], {}
    for x, k, s, add in refs:
        label = s.name
        if not label:
            # A private definition referenced by its .text section symbol.
            check(s['st_info']['type'] == 'STT_SECTION' and s['st_value'] == 0, 'section symbol')
            i = s['st_shndx']
            label, = [f[0] for f in obj.funcs if f[3] == i and f[4] == 0]
            check(obj.sections[i].name == '.text.'+label, 'section binding')
        ops.append([x, k, add, label])
        if start == NEXT and k == 2:
            i, offset, n = obj.referent(s, add+4)
            check(n == 24 and offset == 0, 'Location object')
            (at, (kind, sym, plus)), = obj.relocs[i].items()
            check((at, kind, plus) == (0, 1, 0), 'Location path link')
            j, pos, _ = obj.referent(sym, plus)
            literal = obj.bytes(j)[pos:]
            check(literal == NAVIGATE.encode()+bytes(1), 'Location path')
            locations[label] = dict(path=literal[:-1].decode(), record=obj.bytes(i).hex())
    return dict(object=filename, symbol=name, code=body.hex(), operands=ops,
                unwind=extract_unwind(obj, fn), locations=locations)


def extract(path, provider):
    groups, hashes = {}, {}
    for profile in (*PROFILES, 'wrong_offset', 'skip_class'):
        files = sorted((path/profile).glob('tree.tree.*.rcgu.o'))
        check(len(files) == 4, 'object count')
        hashes[profile] = {f.name: sha(f.read_bytes()) for f in files}
        groups[profile] = {f.name: provider(f) for f in files}
    definitions = {hex(a): capture(groups[p], a) for p, addresses in PROFILES.items() for a in addresses}
    row = definitions[hex(A)]
    row['offset'] = 0
    variants = {p: capture(groups[p], A) for p in ('default', 'wrong_offset', 'skip_class')}
    return bytes.fromhex(row.pop('code')), dict(objects=hashes, definitions=definitions,
                                               variants=variants, local_reserve=capture(groups['collector'], RESERVE))


def rebuild(path, provider):
    check(not (path/'a').samefile(path/'b'), 'same output directory')
    first = extract(path/'a', provider)
    check(first == extract(path/'b', provider), 'build disagreement')
    return first


def controls(t, compiler):
    raw = t.read(A, EDGES[A][0])
    changes = {}
    for profile, length in [('default', 1278), ('wrong_offset', 1264), ('skip_class', 1236)]:
        row = compiler['variants'][profile]
        code, ops = bytes.fromhex(row['code']), row['operands']
        check(len(code) == length and matches(A, row['symbol']), 'control length')
        check(row['object'] in compiler['objects'][profile], 'control object')
        reject(validate, A, code, ops, raw, {})
        if profile == 'wrong_offset':
            check(fields(ops) == fields(compiler['definitions'][hex(A)]['operands']), 'operand drift')
            diff = compare(code, raw, fields(ops))
            check(diff['non_relocation_difference_offsets'] == [125, 1024], 'state displacement')
            for i in [125, 1024]:
                check(struct.unpack_from('<I', code, i)[0] == 0x668
                      and struct.unpack_from('<I', raw, i)[0] == 0x670, 'wrong state')
            changes[profile] = diff
        else:
            check(sum(o[3] == 'classify' for o in ops) == (0 if profile == 'skip_class' else 2),
                  'callback control')
            changes[profile] = dict(source_bytes=length, target_bytes=len(raw))
    other = compiler['local_reserve']
    check(other['symbol'] == compiler['definitions'][hex(RESERVE)]['symbol'], 'reserve symbol')
    altered, raw = bytes.fromhex(other['code']), t.read(RESERVE, EDGES[RESERVE][0])
    reject(validate, RESERVE, altered, other['operands'], raw, {})
    changes['local_reserve'] = compare(altered, raw, fields(other['operands']))
    check(not changes['local_reserve']['relocation_qualified'], 'reserve control')
    return changes


def locations(t, source):
    check(len(source['locations']) == 2, 'location count')
    for (_, _, _, name), (_, dest) in zip(source['operands'], EDGES[NEXT][1], strict=True):
        if dest not in LOCS:
            continue
        field = source['locations'][name]
        line, col = LOCS[dest]
        data = bytes.fromhex(field['record'])
        check(field['path'] == NAVIGATE and data == struct.pack('<QQII', 0, len(NAVIGATE), line, col),
              'location source')
        check(t.read(dest+8, 16) == data[8:] and t.read(t.rel[dest], len(NAVIGATE)) == NAVIGATE.encode(),
              'location linkage')


def callers(t):
    # Both profiled reads in the Info API place the metadata view before
    # the complete state reference in the closure following the iterator.
    sites = []
    for site in (0x2a3c93e, 0x2a3cbfa):
        code = t.read(site-27, 32)
        check(0x2a3c600 <= site-27 < site+5 <= t.fde[0x2a3c600], 'outer caller range')
        check(code[:28] == bytes.fromhex('488d8890000000 48894c2458 4889442460 488d7c2470 488d742410 e8')
              and rel32(code, site-27, 28) == CALLERS[A][0], 'closure capture')
        sites.append(dict(site=site, owner=0x2a3c600, destination=CALLERS[A][0]))
    check(t.read(0x2f0f7a4, 7) == bytes.fromhex('49c70702000000'), 'missing row marker')
    return sites


def replay(t, body, compiler, guard):
    from elftools.elf.elffile import ELFFile
    check(sha(t.raw) == SHA, 'target digest')
    frames = eh_frame_records(t.raw)[1]
    lookup = {f['start']: f for f in frames}
    base, _, n, _ = t.sec['.text']
    text = t.read(base, n)
    sites = {}
    for address, (caller, site) in CALLERS.items():
        hits = guard['incoming'](text, base, address, frames)
        check([(s['caller'], s['site'], s['opcode']) for s in hits] == [(caller, site, 'call')],
              'incoming scan')
        sites[address] = hits
    check(t.read(RESUME, 2) == b'\xff\x25', 'PLT opcode')
    slot = rel32(t.read(RESUME, 6), RESUME, 2)
    with (ROOT/'artifacts/node/115/hl-node').open('rb') as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
        check((r['r_info_type'], r['r_addend']) == (7, 0)
              and e.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume',
              'unwind import')
    for got, dest in GOT.items():
        check(t.rel[got] == dest and dest in lookup, 'GOT binding')
    definitions = compiler['definitions']
    check(GROW in lookup, 'reserve growth edge')
    locations(t, definitions[hex(NEXT)])
    outer = callers(t)
    records, support = [], []
    offset = 0
    for profile, group in PROFILES.items():
        symbols = {a: definitions[hex(a)]['symbol'] for a in EDGES}
        for start in group:
            length, refs = EDGES[start]
            source = definitions[hex(start)]
            if start in CALLERS:
                check(source['offset'] == offset, 'source position')
                code = body[offset:offset+length]
                offset += length
            else:
                code = bytes.fromhex(source['code'])
            ops = source['operands']
            frame = lookup[start]
            check(source['object'] in compiler['objects'][profile], 'object')
            check(matches(start, source['symbol']) and start+length == t.fde[start] == frame['end'], 'FDE')
            raw = t.read(start, length)
            validate(start, code, ops, raw, symbols)
            stats = compare(code, raw, fields(ops))
            check(stats['relocation_qualified'], 'body')
            for i in range(length*8):
                bad = bytearray(raw)
                bad[i//8] ^= 1 << (i%8)
                reject(validate, start, code, ops, bad, symbols)
            for x, _ in refs:
                bad = bytearray(raw)
                bad[x] ^= 1
                check(compare(code, bad, fields(ops))['relocation_qualified'], 'mask control')
                reject(validate, start, code, ops, bad, symbols)
            for bad in (raw[:-1], raw+b'\0', t.read(start-1, length), t.read(start+1, length)):
                reject(validate, start, code, ops, bad, symbols)
            record = dict(start=start, end=start+length, profile=profile, frame=frame,
                          source_body_sha256=sha(code), target_body_sha256=sha(raw), comparison=stats,
                          relocations=fields(ops), destinations=[dest for _, dest in refs],
                          target_unwind=unwind(t, start, frame, source['unwind']))
            if start in CALLERS:
                twins = guard['twins'](text, base, code, fields(ops), frames)
                check([h['start'] for h in twins] == [start], 'collector uniqueness')
                record.update(source_offset=source['offset'], callers=sites[start], resume_slot=slot, outer=outer)
                records.append(record)
            else:
                support.append(record)
    check(offset == len(body), 'unclaimed compiler bytes')
    return records, support, controls(t, compiler)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--delta', type=Path)
    args = ap.parse_args()
    check(__debug__ and (not args.write or args.objects is not None), 'build inputs required')
    provider = runpy.run_path(str(HERE.parent/'RE-008-alt-state-decoders/census.py'))
    guard = runpy.run_path(str(HERE.parent/'RE-001-node115-map-guards/census.py'))
    t = provider['Target']()
    blob, report = HERE/'bodies.bin', HERE/'census.json'
    if args.objects is not None:
        body, compiler = rebuild(args.objects, provider['Obj'])
    else:
        body, compiler = blob.read_bytes(), json.loads(report.read_bytes())['compiler']
    records, support, changes = replay(t, body, compiler, guard)
    data = (json.dumps(dict(target_sha256=SHA, compiler=compiler, records=records, support=support,
                            controls=changes), indent=2)+'\n').encode()
    if args.write:
        blob.write_bytes(body)
        report.write_bytes(data)
    check(blob.read_bytes() == body and report.read_bytes() == data, 'archive')
    if args.delta:
        args.delta.write_text(json.dumps(build_delta(records, sha(body), sha(data)), indent=2)+'\n')
    print('RE-001 #3906 node #115', SHA, flush=True)
    for root in records:
        print('collector', hex(root['start']), root['callers'], flush=True)
    for r in records + support:
        m = r['comparison']
        print(hex(r['start']), m['bytes'], 'raw', m['raw_equal_bytes'], 'outside fields',
              m['equal_non_relocation_bytes'], 'rejected', m['bytes']*8, 'flips, 4 bounds and',
              len(r['relocations']), 'redirects', flush=True)
    print('state control differences', changes['wrong_offset']['non_relocation_difference_offsets'], flush=True)
    print('default and skipped classifier lengths',
          changes['default']['source_bytes'], changes['skip_class']['source_bytes'], flush=True)
    print('local reserve differences', changes['local_reserve']['non_relocation_difference_offsets'], flush=True)
    print('bodies.bin', sha(body), flush=True)
    print('census.json', sha(data), flush=True)


if __name__ == '__main__':
    main()

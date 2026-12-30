"""RE-001 #3906. Check the 96-byte deque transfer, five cleanup bodies and two control families."""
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
WINDOW_PREFIX = 'node115-foundation-deque-promote-96-'
START = 0x236f6f0
SLICE, VECTOR, DROP = 0x24b2fa0, 0x2307ca0, 0x2324770
SROW, VROW, TREE, DEQUE = 0x24b26a0, 0x2307770, 0x24822a0, 0x24fd330
MALLOC, ERROR, FREE, PANIC, RESUME = 0x64df480, 0x64df498, 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {MALLOC: 0x6355830, ERROR: 0x141e264, FREE: 0x635de30, PANIC: 0x1680cab}

# Field offsets are relative to STT_FUNC. The second value is the independently
# checked ELF destination (the slot for a GOT load or indirect branch).
ROW = (196, [(91, DEQUE), (121, FREE), (150, TREE), (184, FREE), (192, RESUME)])
EDGES = {
    START: (1394, [(50, ERROR), (72, MALLOC), (1033, SLICE), (1044, SLICE), (1075, FREE),
                   (1136, SLICE), (1167, FREE), (1177, VECTOR), (1185, PANIC), (1191, PANIC),
                   (1276, SLICE), (1287, SLICE), (1304, RESUME), (1323, FREE), (1331, RESUME),
                   (1344, SLICE), (1359, PANIC), (1378, FREE), (1384, PANIC), (1390, PANIC)]),
    SLICE: (276, [(40, FREE), (127, TREE), (155, DEQUE), (219, FREE), (253, SROW),
                  (266, RESUME), (272, PANIC)]),
    VECTOR: (94, [(8, DROP), (43, FREE), (82, FREE), (90, RESUME)]),
    DROP: (292, [(45, FREE), (143, TREE), (165, DEQUE), (235, FREE), (269, VROW),
                 (282, RESUME), (288, PANIC)]),
    SROW: ROW,
    VROW: ROW,
}
OPCODES = {(SLICE, 40): '4c8b25', (DROP, 45): '4c8b2d', (VECTOR, 43): 'ff25',
           (SROW, 121): 'ff25', (VROW, 121): 'ff25'}
ROLES = {
    START: ('3vecINtB6_3VecTyNt', '3N88', '12FromIterator', '9from_iter', '9vec_deque9into_iter8IntoIter'),
    SLICE: ('13drop_in_placeSTyNt', '3N88'),
    VECTOR: ('13drop_in_placeINtNt', '3vec3VecTyNt', '3N88'),
    DROP: ('3vecINtB5_3VecTy', '3N88', '4Drop4drop'),
    SROW: ('13drop_in_placeTyNt', '3N88'),
    VROW: ('13drop_in_placeTyNt', '3N88'),
    TREE: ('5btree3map', '8IntoIteryNt', '5Inner', '4Drop4drop'),
    DEQUE: ('9vec_deque', '8VecDequeTyNt', '5Inner', '4Drop4drop'),
}
EXTERNAL = {
    MALLOC: '_rjem_malloc', FREE: '_rjem_sdallocx', RESUME: '_Unwind_Resume',
    PANIC: '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup',
    ERROR: '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error',
}
PROFILES = {'collect': (START,), 'slice': (SLICE, SROW), 'vector': (VECTOR, DROP, VROW)}
EXCEPTIONS = {
    START: (72, 64), SLICE: (76, 40), VECTOR: (60, 12),
    DROP: (76, 40), SROW: (72, 16), VROW: (72, 16),
}


def matches(dest, name):
    if dest in EXTERNAL:
        return name == EXTERNAL[dest]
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
        expected = 9 if dest in GOT else 4
        check((x, k, add) == (off, expected, -4), 'RELA metadata')
        check(matches(dest, name) and symbols.setdefault(dest, name) == name, 'symbol binding')
        opcode = bytes.fromhex(OPCODES.get((start, x), 'ff15' if k == 9 else 'e8'))
        check(body[x-len(opcode):x] == opcode and body[x:x+4] == bytes(4), 'object operand')
        check(body[last:x] == raw[last:x] and rel32(raw, start, x) == dest, 'body or displacement')
        last = x + 4
    check(body[last:] == raw[last:], 'tail')


def build_delta(records, bodies_sha, census_sha):
    record, = records
    n = EDGES[START][0]
    check((record['start'], record['end']) == (START, START+n) and
          record['comparison']['relocation_qualified'], 'registration')
    info, code = (str(PACKET / name) for name in ('census.json', 'bodies.bin'))
    return dict(evidence_sha256={info: census_sha, code: bodies_sha}, windows=[
        dict(id=WINDOW_PREFIX+format(START, 'x'), start=START, end=START+n, target='node115',
             label='alloc Vec::from_iter from VecDeque::IntoIter, 96-byte rows with a nested map at +64 '
                   '(layout witness 0x236f6f0)',
             component='foundation', dependency='rust-alloc',
             source_kind='rustc 1.95.0 sysroot-crate rebuild', evidence=info,
             target_body_sha256=record['target_body_sha256'],
             source=dict(path=code, encoding='binary', offset=0, length=n,
                         body_sha256=record['source_body_sha256']),
             relocations=dict(path=info, pointer=['records', 0, 'relocations']),
             boundary_basis='Complete #115 .text FDE and post-ThinLTO STT_FUNC, caller, CFI, LSDA and five cleanup bodies checked')])


def extract_unwind(obj, fn):
    symbol, _, _, section, _ = fn
    eh, = (i for i, s in enumerate(obj.sections) if s.name == '.eh_frame')
    refs, data = obj.relocs[eh], obj.bytes(eh)
    pos, = [p-8 for p, (kind, s, add) in refs.items() if (kind, s['st_shndx'], add) == (2, section, 0)]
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


def capture(objects, start):
    # Index by compiler role and CGU. Keep the copy used by Vec::drop and
    # slice cleanup in their respective support profiles.
    unit = 1 if start == START else 3
    (filename, obj), = [(n, o) for n, o in objects.items() if f'-cgu.{unit}.' in n]
    fn, = [f for f in obj.funcs if matches(start, f[0])]
    name, body, refs, sec, offset = fn
    check(offset == 0 and obj.bytes(sec) == body, 'section extent')
    ops = [[x, k, add, s.name] for x, k, s, add in refs]
    return dict(object=filename, symbol=name, code=body.hex(), operands=ops,
                unwind=extract_unwind(obj, fn))


def extract(path, provider):
    groups, hashes = {}, {}
    for profile in [*PROFILES, 'control', *('shifted_'+g for g in PROFILES)]:
        files = sorted((path/profile).glob('tree.tree.*.rcgu.o'))
        units = 3 if profile.endswith('collect') or profile == 'control' else 4
        check(len(files) == units, 'object count')
        hashes[profile] = {f.name: sha(f.read_bytes()) for f in files}
        groups[profile] = {f.name: provider(f) for f in files}

    def gather(prefix):
        return {hex(a): capture(groups[prefix+profile], a)
                for profile, addresses in PROFILES.items() for a in addresses}

    definitions = gather('')
    root = definitions[hex(START)]
    body = bytes.fromhex(root.pop('code'))
    # The collector profile's own helpers have different inlining. Keep their
    # complete intervals, and never equate those with the separate profiles.
    local = {}
    for addr in (SLICE, VECTOR):
        names = {ref[3] for ref, (_, dst) in zip(root['operands'], EDGES[START][1], strict=True)
                 if dst == addr}
        (filename, fn), = [(n, f) for n, o in groups['collect'].items() for f in o.funcs
                           if f[0] in names]
        local[hex(addr)] = dict(object=filename, symbol=fn[0], code=fn[1].hex(),
                                operands=[[x, k, add, s.name] for x, k, s, add in fn[2]])
    return body, dict(objects=hashes, definitions=definitions, local_helpers=local,
                      no_slices=capture(groups['control'], START), shifted=gather('shifted_'))


def rebuild(path, provider):
    check(not (path/'a').samefile(path/'b'), 'same output directory')
    first = extract(path/'a', provider)
    check(first == extract(path/'b', provider), 'build disagreement')
    return first


def reject(func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise ValueError('accepted corruption')


def controls(t, body, compiler):
    control = compiler['no_slices']
    original = compiler['definitions'][hex(START)]
    code = bytes.fromhex(control['code'])
    check(matches(START, control['symbol']) and len(code) == 1403 and not code == body,
          'missing second consumer')
    check(control['unwind']['lsda'] != original['unwind']['lsda']
          and control['unwind']['fde'][42:] != original['unwind']['fde'][42:], 'unwind control')
    reject(validate, START, code, control['operands'], t.read(START, len(body)), {})
    for addr, size in [(SLICE, 180), (VECTOR, 288)]:
        local = compiler['local_helpers'][hex(addr)]
        check(len(bytes.fromhex(local['code'])) == size != EDGES[addr][0], 'local helper extent')
        check(matches(addr, local['symbol']) and all(
            local['symbol'] == ref[3] for ref, (_, dst) in
            zip(original['operands'], EDGES[START][1], strict=True) if dst == addr), 'local helper')
    changes = {}
    for addr, (n, edges) in EDGES.items():
        alt = compiler['shifted'][hex(addr)]
        check(matches(addr, alt['symbol']), 'shifted symbol')
        new = bytes.fromhex(alt['code'])
        ops = alt['operands']
        old = compiler['definitions'][hex(addr)]
        check(fields(ops) == fields(old['operands']), 'shifted field metadata')
        check(all(matches(dest, opname) for (_, _, _, opname), (_, dest)
                  in zip(ops, edges, strict=True)), 'shifted role')
        raw = t.read(addr, n)
        stats = compare(new, raw, fields(ops))
        if addr in (START, VECTOR):
            check(stats['relocation_qualified'], 'unchanged control')
            validate(addr, new, ops, raw, {})
        else:
            reject(validate, addr, new, ops, raw, {})
            check(not stats['relocation_qualified'], 'shifted cleanup')
        changes[hex(addr)] = stats
    return changes


def replay(t, body, compiler, guard):
    from elftools.elf.elffile import ELFFile
    check(sha(t.raw) == SHA, 'target digest')
    frames = eh_frame_records(t.raw)[1]
    lookup = {f['start']: f for f in frames}
    base, _, n, _ = t.sec['.text']
    text = t.read(base, n)
    sites = guard['incoming'](text, base, START, frames)
    check([(s['caller'], s['site'], s['opcode']) for s in sites] ==
          [(0x23a13b0, 0x23a13dc, 'call')], 'incoming scan')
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
    check(all(a in lookup for a in (TREE, DEQUE)), 'nested drop boundaries')
    definitions = compiler['definitions']
    records = []
    for profile, group in PROFILES.items():
        symbols = {a: definitions[hex(a)]['symbol'] for a in group}
        for start in group:
            length, refs = EDGES[start]
            source = definitions[hex(start)]
            code = body if start == START else bytes.fromhex(source['code'])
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
            if start == START:
                twins = guard['twins'](text, base, body, fields(ops), frames)
                check([h['start'] for h in twins] == [START], 'collector uniqueness')
                record.update(source_offset=0, callers=sites, resume_slot=slot)
            records.append(record)
    return records, controls(t, body, compiler)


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
    records, changes = replay(t, body, compiler, guard)
    root, *support = records
    data = (json.dumps(dict(target_sha256=SHA, compiler=compiler, records=[root], support=support,
                            shifted_comparison=changes), indent=2)+'\n').encode()
    if args.write:
        blob.write_bytes(body)
        report.write_bytes(data)
    check(blob.read_bytes() == body and report.read_bytes() == data, 'archive')
    if args.delta:
        args.delta.write_text(json.dumps(build_delta([root], sha(body), sha(data)), indent=2)+'\n')
    print('RE-001 #3906 node #115', SHA, flush=True)
    print('collector objects', compiler['objects']['collect'], flush=True)
    print('caller', root['callers'], flush=True)
    for r in records:
        m = r['comparison']
        print(hex(r['start']), m['bytes'], 'raw', m['raw_equal_bytes'], 'outside fields',
              m['equal_non_relocation_bytes'], 'rejected', m['bytes']*8, 'flips, 4 bounds and',
              len(r['relocations']), 'redirects', flush=True)
    print('collector CIE, FDE and LSDA', root['target_unwind'], flush=True)
    print('no as_slices consumer', len(bytes.fromhex(compiler['no_slices']['code'])), flush=True)
    for dest, control in changes.items():
        print('row offset 56', dest, control['non_relocation_difference_offsets'], flush=True)
    print('bodies.bin', sha(body), flush=True)
    print('census.json', sha(data), flush=True)


if __name__ == '__main__':
    main()

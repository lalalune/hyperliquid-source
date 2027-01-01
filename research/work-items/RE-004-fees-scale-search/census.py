"""RE-004 #3913. Six complete Rayon specializations in the scale traversal."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / 'RE-004-i3913-fees-rebuild-traversal-abi'
base = runpy.run_path(str(HERE.parent / 'RE-004-fees-user-insertion/census.py'))
target, pretty, refs, span, progress = (base[k] for k in ('target', 'pretty', 'refs', 'span', 'byte_progress'))
WINDOW_PREFIX = 'node115-fees-scale-search-'
SEARCH, DRIVER, SPLIT = 0x457cbf0, 0x3ddba40, 0x3ebec70
WORKER, SLOT, REGISTRY = 0x5bbd780, 0x64e4e70, 0x5bbc210
LEAF = 0x41c8750
RANGE = 0x41cac80
MAXIMUM = 0x44ec410
SIZES = {SEARCH: 188, DRIVER: 126, SPLIT: 927, LEAF: 864, RANGE: 254, MAXIMUM: 399}


def build_delta(records, bodies_sha, census_sha):
    stem = HERE.relative_to(ROOT).as_posix()
    evidence, data = stem+'/census.json', stem+'/bodies.bin'
    windows = []
    for i, (va, r) in enumerate(zip(SIZES, records, strict=True)):
        assert r['start'] == va and r['end'] == va+SIZES[va] and r['result']['relocation_qualified']
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
            dependency='vendored-crates', label={
                SEARCH: 'Rayon find_first over six fee scales via FlatMap and FilterMap',
                DRIVER: 'Rayon bridge callback for fee scale DrainProducer via 0x457cbf0',
                SPLIT: 'Rayon recursive splitter for the six-scale fee search',
                LEAF: 'Rayon FlatMapFolder over the fee scale iterator',
                RANGE: 'Rayon inclusive u64 quantity range under the fee scale folder',
                MAXIMUM: 'Rayon chained maximum endpoint branch of fee quantity traversal'
            }[va], start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=SIZES[va],
                        body_sha256=r['source_body_sha256']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    defs = {}
    for path in sorted((ROOT/'work/fees-scale-search/pie'/run).glob('probe.*.rcgu.o')):
        if not path.name.startswith(('probe.probe.', 'probe.rayon_core-')):
            continue
        u = pretty.parse(path.read_bytes())
        for s in u[3]:
            if s[0] and s[1] in (1, 2) and s[2] and s[4]:
                defs[s[0]] = (u, s)
    return defs


def edges(item):
    u, s = item
    return [(o, k, a, ref[0] or u[0][ref[2]]['name']) for o, k, a, ref in refs(u, s[2])]


def frame_info(item, frame, tools):
    read = tools[0]
    u, s = item
    eh = u[2]['.eh_frame']
    pc, = [o for o, k, a, t in refs(u, eh) if k == 2 and not a and t[2] == s[2]]
    size, back = struct.unpack_from('<II', u[1][eh], pc-8)
    obj = u[1][eh][pc-8:pc-4+size]
    f = frame['fde']
    linked = read(f, 4+struct.unpack('<I', read(f, 4))[0])
    assert f+8+struct.unpack_from('<i', linked, 8)[0] == frame['start']
    assert struct.unpack_from('<I', linked, 12)[0] == s[4]
    cie = pc-4-back
    n = struct.unpack_from('<I', u[1][eh], cie)[0]+4
    hdr = u[1][eh][cie:cie+n]
    if frame['start'] == LEAF:
        ls = u[2]['.gcc_except_table.'+s[0]]
        assert '.rela.gcc_except_table.'+s[0] not in u[2]
        assert (pc+9, 2, 0, ls) in [(o, k, a, t[2]) for o, k, a, t in refs(u, eh)]
        assert len(obj) == len(linked)
        assert obj[12:17] == linked[12:17] and obj[16] == 4 and obj[21:] == linked[21:]
        cv = f+4-struct.unpack_from('<I', linked, 4)[0]
        target_hdr = read(cv, n)
        assert hdr[:19] == target_hdr[:19] and hdr[23:] == target_hdr[23:]
        assert cv+19+struct.unpack_from('<i', target_hdr, 19)[0] == 0x64efa28
        assert tools[2][0x64efa28] == (8, 0, 0x5cad7b0)
        lv = f+17+struct.unpack_from('<i', linked, 17)[0]
        assert lv == 0x331e38 and u[1][ls] == read(lv, 24)
        return dict(object_fde=obj.hex(), target_fde=linked.hex(), extra_nops=0,
                    object_cie=hdr.hex(), target_cie=target_hdr.hex(), lsda_va=lv, lsda=u[1][ls].hex())
    assert hdr[9:12] == b'zR\0'
    assert hdr == read(f+4-struct.unpack_from('<I', linked, 4)[0], n)
    assert obj[12:] == linked[12:]
    return dict(cie=hdr.hex(), object_fde=obj.hex(), target_fde=linked.hex(), extra_nops=0)


def identify(defs):
    find, = [k for k in defs if '15find_first_last10find_first' in k and '9FilterMap' in k
             and '7FlatMap' in k and '8IntoIterdKj6_' in k and '6search' in k]
    wrapper, = [k for k in defs if k.startswith('_RINvC') and '5probe6search' in k and '9FilterMap' in k]
    return find, wrapper


def compare(run, tools, fs):
    read, _, dyn, _ = tools
    default = objects(run)
    defs = objects('range_'+run)
    external, wrapper = identify(defs)
    assert defs[external][1][4] == 243
    find = wrapper
    rayon_find, probe = identify(default)
    assert span(*default[rayon_find]) == span(*default[probe]) == span(*defs[wrapper])
    assert edges(default[rayon_find]) == edges(default[probe]) == edges(defs[wrapper])
    call, = edges(defs[find])
    callback = call[3]
    assert '8Callback' in callback and '15FlatMapConsumer' in callback
    tls, registry, split = [e[3] for e in edges(defs[callback])]
    assert '6FnOnce9call_once' in tls and '15global_registry' in registry
    assert '24bridge_producer_consumer6helper' in split and '13DrainProducerd' in split
    assert dyn[SLOT] == (8, 0, REGISTRY)
    assert fs.range_of(WORKER)['end'] == WORKER+17
    consume, again, fallback, dispatch = [e[3] for e in edges(defs[split])[:4]]
    assert (again, fallback) == (tls, registry)
    assert '13FlatMapFolder' in consume and '12consume_iter' in consume
    assert default[consume][1][4] == 930 and fs.range_of(0x41c8750)['end'] == 0x41c8750+864
    assert '9in_worker' in dispatch
    tls_name = edges(defs[tls])[0][3]
    assert 'WORKER_THREAD_STATE' in tls_name and edges(defs[dispatch])[0][3] == tls_name
    assert edges(defs[dispatch])[1][3] == registry
    auxiliary = []
    for name, va, destinations in [
        (tls, WORKER, [None]),
        (registry, REGISTRY, [0x64ec1d8, 0x64ec1e0, 0x5bbde00, 0x64ec1d8, 0x64bd908, 0x64bd8c0,
                              0x64df9f0, 0x940159, 0x64bd948, 0x64bd8a8, 0x64df6a0, 0x5bbde00,
                              0x64df4c0, 0x5bbde00, 0x63f0a50, 0x64df4c0]),
        (dispatch, 0x3b91f30, [None, SLOT, 0x3b85a40, 0x64df508, 0x6474550, 0x3f136d0, 0x3b8fb60]),
    ]:
        item = defs[name]
        code = span(*item)
        frame = fs.range_of(va)
        assert frame['end'] == va+len(code)
        raw = read(va, len(code))
        linked = bytearray(code)
        fields = []
        for (o, k, add, key), d in zip(edges(item), destinations, strict=True):
            assert add == -4 and code[o:o+4] == bytes(4)
            if d is None:
                assert k == 22 and key == tls_name and o == (12 if va == WORKER else 20)
                assert progress.relaxation_bytes(code, raw, o, 22, 'gottpoff-ie-le')
                assert code[o-3:o] == bytes.fromhex('480305' if va == WORKER else '4c8b25')
                linked[o-3:o] = bytes.fromhex('488d80' if va == WORKER else '49c7c4')
                struct.pack_into('<i', linked, o, -1160)
            else:
                assert k in (2, 4, 9)
                struct.pack_into('<i', linked, o, d+add-va-o)
                if d == 0x64df508:
                    assert dyn[d] == (6, 7, 0) and tools[3](7) == key == 'memcpy'
                if d == 0x6474550:
                    assert 'LOCK_LATCH' in edges(defs[key])[0][3] and dyn[d][0] == 8
            fields.append([o, k, key, d])
        assert linked == raw
        auxiliary.append(dict(start=va, frame=frame, source_hex=code.hex(), target_hex=raw.hex(),
                              raw_equal=sum(x == y for x, y in zip(code, raw, strict=True)), bindings=fields))
    aux = dict(default_twin=rayon_find, tls_offset=-1160, helpers=auxiliary)
    leaf_defs = objects('leaf_'+run)
    assert span(*leaf_defs[consume]) == span(*defs[consume]) and leaf_defs[split][1][4] == 949
    range_name = edges(defs[consume])[0][3]
    assert '15range_inclusive' in range_name and leaf_defs[range_name][1][4] == 189
    assert [e[3] for e in edges(defs[range_name])[:2]] == [tls, registry]
    aux['excluded'] = []
    for e, a, size, expected in zip(edges(defs[range_name])[2:], [0x3ebfdb0, 0x44ec410],
                                     [926, 386], [1185, 399], strict=True):
        assert fs.range_of(a)['end'] == a+expected and defs[e[3]][1][4] == size
        aux['excluded'].append(dict(start=a, source_size=size, target_size=expected,
                                    source_sha256=pretty.sha(span(*defs[e[3]])),
                                    target_sha256=pretty.sha(read(a, expected))))
    max_defs = objects('max_'+run)
    chain = edges(defs[range_name])[-1][3]
    assert '5chain' in chain and '4OnceyE' in chain
    dispatch_max = edges(max_defs[chain])[0][3]
    assert '9in_worker' in dispatch_max and max_defs[dispatch_max][1][4] == 168
    assert fs.range_of(0x3b917f0)['end'] == 0x3b917f0+168
    out = bytearray()
    rows = []
    for va, sym, bindings in [
        (SEARCH, find, [(172, 4, DRIVER)]),
        (DRIVER, callback, [(27, 4, WORKER), (49, 9, SLOT), (105, 4, SPLIT)]),
        (SPLIT, split, [(249, 4, 0x41c8750), (310, 4, WORKER), (371, 9, SLOT), (687, 4, 0x3b91f30),
                        (867, 9, 0x64df4a0), (879, 2, 0x7d3c9f), (886, 2, 0x648f4f8),
                        (897, 9, 0x64df6b8), (904, 2, 0x648f1a0), (910, 9, 0x64df848),
                        (917, 2, 0x648f1b8), (923, 9, 0x64df520)]),
        (LEAF, consume, [(489, 4, 0x41cac80), (661, 9, 0x64df4a0), (788, 2, 0x646e158),
                         (794, 9, 0x64df520), (803, 2, 0x646e140), (809, 9, 0x64df848),
                         (852, 9, 0x64df4a0), (860, 4, 0x63f0a50)]),
        (RANGE, range_name, [(118, 4, WORKER), (149, 9, SLOT), (205, 4, 0x3ebfdb0), (248, 4, 0x44ec410)]),
        (MAXIMUM, chain, [(217, 4, 0x3b917f0), (354, 9, 0x64df4a0), (376, 2, 0x648f1a0),
                          (382, 9, 0x64df848), (389, 2, 0x648f1b8), (395, 9, 0x64df520)]),
    ]:
        if va == MAXIMUM:
            defs = max_defs
        u, s = defs[sym]
        frame = fs.range_of(va)
        n = SIZES[va]
        raw, code = read(va, n), span(u, s)
        assert (frame['start'], frame['end']) == (va, va+n)
        assert (s[1], s[3], s[4]) == (2, 0, n) and u[1][s[2]] == code
        unwind = frame_info((u, s), frame, tools)
        linked = bytearray(code)
        fields = []
        for (o, k, add, name), (offset, kind, dest) in zip(edges((u, s)), bindings, strict=True):
            assert (o, k, add) == (offset, kind, -4) and code[o:o+4] == bytes(4)
            if k == 4:
                assert code[o-1] == 0xe8
                if dest == 0x63f0a50:
                    assert name == '_Unwind_Resume'
                else:
                    assert fs.range_of(dest)['start'] == dest
            elif k == 9:
                assert code[o-2:o] == b'\xff\x15'
                label, end = {
                    SLOT: ('15global_registry', REGISTRY), 0x64df4a0: ('_rjem_sdallocx', 104193584),
                    0x64df6b8: ('panic_fmt', 23596672), 0x64df848: ('panic_const_sub_overflow', 23600704),
                    0x64df520: ('panic_const_add_overflow', 23600544),
                }[dest]
                assert label in name and dyn[dest] == (8, 0, end)
            else:
                assert k == 2 and code[o-2] == 0x8d
                buf = span(*defs[name])
                if dest == 0x7d3c9f:
                    assert buf == read(dest, 9) == b'mid > len'
                else:
                    v, r = defs[name]
                    (pos, kind2, add2, sym2), = refs(v, r[2])
                    assert (pos, kind2, add2) == (0, 1, 0)
                    suffix = b'/src/vec.rs' if dest == 0x648f4f8 else b'/src/iter/find_first_last/mod.rs'
                    _, npath, line, col = struct.unpack('<QQII', buf)
                    assert span(v, sym2)[:npath].endswith(suffix)
                    assert (line, col) == {0x648f4f8: (221, 35), 0x648f1a0: (147, 41), 0x648f1b8: (147, 22),
                                           0x646e158: (147, 22), 0x646e140: (147, 41)}[dest]
                    null, size, l, c = struct.unpack('<QQII', read(dest, 24))
                    assert (null, l, c) == (0, line, col) and dyn[dest][:2] == (8, 0)
                    assert read(dyn[dest][2], size).endswith(suffix)
            struct.pack_into('<i', linked, o, dest+add-va-o)
            fields.append(dict(offset=o, width=4, kind=k, addend=add, symbol=name, symbol_va=dest))
        assert linked == raw
        result = progress.compare(code, raw, fields)
        assert result['relocation_qualified']
        if va == DRIVER:
            assert code == (PREV/'compiler.bin').read_bytes() and raw == (PREV/'bound.bin').read_bytes()
        rows.append(dict(build='max' if va == MAXIMUM else 'range', start=va, end=va+n, symbol=sym, source_offset=len(out), frame=frame,
                         source_body_sha256=pretty.sha(code), target_body_sha256=pretty.sha(raw),
                         target_hex=raw.hex(), relocations=fields, unwind=unwind, result=result))
        out.extend(code)
    return bytes(out), rows, aux


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    read = tools[0]
    assert read(0x36a5cb2, 1) == b'\xe8'
    assert struct.unpack('<i', read(0x36a5cb3, 4))[0]+0x36a5cb7 == SEARCH
    bodies, rows, aux = compare('a', tools, fs)
    assert (bodies, rows, aux) == compare('b', tools, fs)
    direct = objects('direct')
    find, wrapper = identify(direct)
    assert len(span(*direct[wrapper])) == 180
    assert span(*direct[find]) == bodies[:188]
    short = objects('short')
    split, = [name for name in short if '24bridge_producer_consumer6helper' in name and '13DrainProducer' in name
              and name.startswith('_RINvNvNtNt') and '15FlatMapConsumer' in name]
    assert len(span(*short[split])) == 849
    print('direct wrapper 180, find_first still 188. 16-unit splitter 849 vs 927.')
    from elftools.elf.elffile import ELFFile
    with (ROOT/target.BINARY).open('rb') as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        start, buf = text['sh_addr'], text.data()
        tls, = [s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS']
        assert tls['p_memsz'] == 0x1180 and -tls['p_memsz'] <= aux['tls_offset'] < 0
    for r in rows:
        va = r['start']
        fields = r['relocations']
        raw = bytes.fromhex(r['target_hex'])
        n = len(raw)
        code = bodies[r['source_offset']:r['source_offset']+n]
        mask = {i for field in fields for i in range(field['offset'], field['offset']+4)}
        i, hits = 0, []
        while True:
            pos = buf.find(code[:min(mask)], i)
            if pos < 0:
                break
            i = pos+1
            if pos+n <= len(buf) and all(x == y or j in mask for j, (x, y) in enumerate(zip(code, buf[pos:pos+n]))):
                hits.append(start+pos)
        assert hits == [va]
        callers = sorted(target.callers(img, fs, va))
        assert callers == {SEARCH: [0x36a58d0], DRIVER: [SEARCH], LEAF: [SPLIT], RANGE: [LEAF], MAXIMUM: [RANGE],
                           SPLIT: [0x35c4920, 0x35c79b0, 0x371f0f0, 0x3b85a40, DRIVER]}[va]
        r.update(callers=callers, shape_hits=hits)
        def accepts(candidate, moved=None):
            if len(candidate) != n:
                return False
            rebuilt = bytearray(code)
            for field in fields:
                off = field['offset']
                dest = field['symbol_va'] + (8 if off == moved else 0)
                struct.pack_into('<i', rebuilt, off, dest+field['addend']-va-off)
            return rebuilt == candidate
        assert accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\x00')
        for field in fields:
            assert not accepts(raw, field['offset'])
        for i in range(n):
            for bit in range(8):
                change = bytearray(raw)
                change[i] ^= 1 << bit
                assert not accepts(change)
        print(hex(va), hex(va+n), 'FDE', hex(r['frame']['fde']), r['result']['raw_equal_bytes'],
              'of', n, 'raw, fields', len(fields), 'one text hit, callers', *map(hex, callers))
    for h in aux['helpers']:
        print('auxiliary', hex(h['start']), h['raw_equal'], 'of', len(h['target_hex'])//2, 'fields', len(h['bindings']))
    print('rejected', len(bodies)*8, 'single-bit mutations, 12 extent changes and 34 destination shifts')
    print('default consume_iter 930 vs 864. Limit 40 splitter 949 vs 927. Limit 40 range 189 vs 254.')
    print('limit 200 excludes 0x3ebfdb0 926 vs 1185 and 0x44ec410 386 vs 399')
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'probe.rs').read_bytes()),
               records=rows, auxiliary=aux)
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/name
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()

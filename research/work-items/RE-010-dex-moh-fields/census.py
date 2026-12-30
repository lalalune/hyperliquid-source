"""RE-010 #3920. Rebuild ss and df helpers from the two MainOrHip3 probes."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import types

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
JSON = ROOT / 'research/work-items/RE-010-dex-json-moh'
WINDOW_PREFIX = 'node115-dex-moh-fields-'

# Caller FDE, call VA, target FDE, key VA, ordered object relocation destinations.
SS = [
    (0x2bc1e40, 0x2bc21f5, 0x21f6c40, 0x60c3a1, [0x25e8750, 0x2bc33c0, 0x231dc90, 0x231e050]),
    (0x44fc220, 0x44fc5b6, 0x4127370, 0x7d0782, [0x41c6110, 0x44a0260, 0x43bd550, 0x43bd910]),
    (0x549d300, 0x549d6b5, 0x5270160, 0x928e74, [0x57cf860, 0x549e0e0, 0x5963650, 0x5963a10]),
]
DF = [
    (0x2bc22a0, 0x2bc25fd, 0x2cec9a0, 0x60c3a3,
     [0x60c3a3, 0x26077c0, 0x2526010, 0x60eaf4, 0x644f4a0, 0x64df730, 0x5f2167, 0x6433bb0, 0x64df730, 0x231e050]),
    (0x549cea0, 0x549d207, 0x567af50, 0x928e76,
     [0x928e76, 0x510d230, 0x5008ba0, 0x928c8c, 0x64ab868, 0x64df730, 0x91c251, 0x64a1eb8, 0x64df730, 0x5963a10]),
]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i, r in enumerate(records):
        a, end = r['frame']['start'], r['frame']['end']
        windows.append(dict(id=WINDOW_PREFIX+format(a, 'x'), component='dex-registry',
            dependency='vendored-crates', target='node115', start=a, end=end, evidence=doc,
            label=f"MainOrHip3 {r['role']} ({a:#x})", target_body_sha256=r['target_body_sha256'],
            source=dict(path=body, encoding='binary', offset=r['source_offset'], length=end-a,
                        body_sha256=r['source_body_sha256']),
            source_kind='Published serde crates instantiated by an independent Rust harness',
            boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO serde specialization STT_FUNC',
            relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(evidence_sha256={body:bodies_sha, doc:census_sha}, windows=windows)


def incoming(caller, call, va, role):
    start = call - (27 if caller == 0x44fc220 else 29 if role == 'ss' else 12 if role == 'df' else 0)
    check(caller <= start and call+5 <= frames[caller]['end'], 'caller extent')
    code = m.read(node, start, call+5-start, '.text')
    check(code[-5] == 0xe8 and m.destination(code, start, len(code)-4) == va, 'call')
    check(m.destination(code[:-4]+bytes([code[-4]^1])+code[-3:], start, len(code)-4) != va, 'redirect')
    if role == 'ss':
        check(code[:10] == bytes.fromhex('4d8d8690000000488d15') and
              code[-10:-5] == bytes.fromhex('b902000000'), 'ss offset and length')
    elif role == 'df':
        check(code[:4] == bytes.fromhex('4883c348'), 'df offset')
    return dict(frame=frames[caller], call=call, start=start, code=code.hex())


def fields(spec, funcs, units, reference, role):
    from tree import literal
    caller, call, va, key, dest = spec
    name = reference['symbol']
    obj, sec = funcs[name]
    r = m.compare(node, frames, va, name, obj, sec)
    check('unwind' in r and r['object'] == reference['object'], 'rebuilt field')
    edge = incoming(caller, call, va, role)
    if role == 'ss':
        check(m.destination(bytes.fromhex(edge['code']), edge['start'], 10) == key, 'ss key address')
        expected = iter(['write_str', 'Hip3StarState', 'finish_grow', 'do_reserve_and_handle'])
    else:
        expected = iter(['serialize_key', 'collect_seq', 'do_reserve_and_handle'])
    check(m.read(node, key, 2, '.rodata') == role.encode(), 'field name')
    check([x['base'] for x in r['relocations']] == dest, 'destinations')
    constants = {}
    for f in r['relocations']:
        off, kind, a = f['offset'], f['kind'], f['base']
        symbol = f['symbol'].removeprefix('.text.')
        check(f['addend'] == -4, 'addend')
        if kind == 4:
            check(next(expected) in symbol and sec.data()[off-1] == 0xe8, 'callee')
            if hex(a) not in callees:
                callees[hex(a)] = m.compare(node, frames, a, symbol, *funcs[symbol])
            check(callees[hex(a)]['source_body_sha256'] == m.digest(funcs[symbol][1].data()), 'callee body')
        elif kind == 9:
            check(a == 0x64df730 and relative[a] == 0x1680e60 and 'panicking5panic' in symbol, 'panic GOT')
            constants[hex(a)] = hex(relative[a])
        else:
            u, section, sym = j.data_symbol(obj, sec, off, units)
            if off in (123, 148):
                loc = literal(u, section, node, a, relative)
                check(loc == [j.PREFIX+'/src/ser.rs', 747 if off == 123 else 664, 42, '0x449ad3'], 'Location')
                constants[hex(a)] = loc
            else:
                size = sym['st_size'] or section.data_size
                data = section.data()[sym['st_value']:sym['st_value']+size]
                text = b'df' if off == 19 else b'internal error: entered unreachable code'
                check(data == text == m.read(node, a, size, '.rodata'), 'literal')
                check(bytes([data[0]^1])+data[1:] != text, 'changed literal')
                constants[hex(a)] = text.decode()
    check(next(expected, None) is None, 'edge count')
    r.update(incoming=edge, role=role+' serialize_field', constants=constants)
    return r


def json_sequences(tmp, field_rows):
    """Bind the stand-in map value of 88fcd36a12 to the concrete fee serializer."""
    from tree import literal
    p = tmp/'key'
    cache = tmp/'key-cache'
    j.stage(p, False)
    ext = ROOT/'research/work-items/RE-002-i3929-json-collect-seq-p10/harness/ext'
    toml = p/'Cargo.toml'
    toml.write_text(toml.read_text(encoding="utf-8").replace('[dependencies]',
        '[dependencies]\njson-seq-ext = { path = "'+str(ext)+'" }').replace(
        'node-runtime/vendor/itoa-1.0.19', 'node115-risk-question-entry/vendor/itoa-1.0.11'), encoding="utf-8")
    (p/'Cargo.lock').write_bytes((HERE/'Cargo.lock.in').read_bytes())
    main = p/'src/main.rs'
    main.write_text(main.read_text(encoding="utf-8").replace('Buckets<u64, DeployerFeeState>',
        'Buckets<FeeKey, DeployerFeeState>')+'use json_seq_ext::X2 as FeeKey;\n', encoding="utf-8")
    funcs = m.build(p, cache)
    units = list(j.objects(cache))
    name, = [n for n,(o,s) in funcs.items() if 'serialize_field' in n and s.data_size == 196
             and m.fields(o,s)[0].get('literal') == '6466']
    rels = node.get_section_by_name('.rela.dyn')
    slot, = [r for r in rels.iter_relocations() if r['r_offset'] == 0x64df508]
    check(slot['r_info_type'] == 6 and slot['r_addend'] == 0 and
          node.get_section(rels['sh_link']).get_symbol(slot['r_info_sym']).name == 'memcpy', 'memcpy import')
    chains = []
    for base, addr, integer, value in [(field_rows[0], 0x2526010, 0x243c060, 0x2bc4a40),
                                       (field_rows[1], 0x5008ba0, 0x54282a0, 0x549f240)]:
        field = m.compare(node, frames, base['frame']['start'], name, *funcs[name])
        check('unwind' in field and field['object'] == base['object'], 'alternate field')
        edge, = [f for f in field['relocations'] if f['offset'] == 87]
        check(edge['base'] == addr and 'collect_seq' in edge['symbol'], 'sequence edge')
        fn = edge['symbol'].removeprefix('.text.')
        seq = m.compare(node, frames, addr, fn, *funcs[fn])
        check('unwind' in seq and seq['source_body_sha256'] ==
              'e6c02bab9519739264b03d624fd459a31b499fa3ab5cd09bed8dd2c843547c84', 'sequence')
        calls = {base['relocations'][-1]['base']:'do_reserve_and_handle', integer:'u64$GT$5write',
                 value:'..DeployerFeeState'}
        targets, locations = {}, {}
        for r in seq['relocations']:
            a, k, off = r['base'], r['kind'], r['offset']
            symbol = r['symbol'].removeprefix('.text.')
            check(r['addend'] == -4, 'sequence addend')
            if k == 4:
                check(calls[a] in symbol and funcs[fn][1].data()[off-1] == 0xe8, 'sequence call')
                if hex(a) not in targets:
                    targets[hex(a)] = m.compare(node, frames, a, symbol, *funcs[symbol])
                target = targets[hex(a)]
                check('unwind' in target and target['symbol'] == symbol, 'sequence callee')
            elif k == 2:
                o, s, _ = j.data_symbol(*funcs[fn], off, units)
                loc = literal(o, s, node, a, relative)
                check(loc == [j.PREFIX+'/src/ser.rs', {1678:1989, 1691:1979}[off], 9, '0x449ad3'], 'overflow')
                locations[hex(a)] = loc
            elif a == 0x64df508:
                check(symbol == 'memcpy', 'copy')
            else:
                expected, dst = {0x64df848:('sub_overflow', 0x1681e40),
                                 0x64df520:('add_overflow', 0x1681da0)}[a]
                check(expected in symbol and relative[a] == dst, 'panic target')
        check(len(targets) == 3 and len(locations) == 2 and len(seq['relocations']) == 24, 'loop edges')
        print('JSON df', hex(addr), seq['comparison']['raw_equal_bytes'], 'of 1701, fee',
              hex(value), targets[hex(value)]['comparison']['raw_equal_bytes'], 'of 685')
        chains.append(dict(field=field, sequence=seq, targets=targets, locations=locations))
    return dict(main=m.digest(main.read_bytes()), ext=m.digest((ext/'src/lib.rs').read_bytes()), chains=chains)


def run():
    global j, m, check, frames, node, relative, callees
    setup = runpy.run_path(str(JSON/'census.py'))['setup']
    setup()
    j = types.SimpleNamespace(**setup.__globals__)
    m = j.parent
    check = m.require
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(m.digest(raw) == m.NODE_SHA, 'node #115')
    print('RE-010 #3920 dex-registry node #115', m.NODE_SHA)
    node = m.ELFFile(io.BytesIO(raw))
    frames = {r['start']:r for r in m.eh_frame_records(raw)[1]}
    relative = {off:add for off,info,add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info == 8}
    records, callees, parents = [], {}, {}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        for packet, driver in [(JSON, j), (j.PARENT, m)]:
            path = Path(tmp)/packet.name
            cache = path/'cache'
            data = (packet/'census.json').read_bytes()
            parents[packet.name] = m.digest(data)
            doc = json.loads(data)
            if driver is m:
                os.environ.pop('CARGO_ENCODED_RUSTFLAGS')
            src = driver.stage(path, False)
            check(src == doc['source' if driver is j else 'driver'], 'source')
            funcs = m.build(path, cache)
            if driver is j:
                units = list(j.objects(cache))
                ref = doc['helpers']['0x4501520']
                check(ref['source_length'] == 196 and ref['frame']['end']-0x4501520 == 51, 'JSON counterexample')
                records.extend(fields(s, funcs, units, ref, 'df') for s in DF)
                joined = json_sequences(Path(tmp), records)
            else:
                ref = doc['dependencies']['0x4127370']
                records.extend(fields(s, funcs, [], ref, 'ss') for s in SS)
                for writer in doc['records']:
                    bridge = writer['fee_path']
                    c = bridge['collector']
                    caller, va = bridge['frame']['start'], c['frame']['start']
                    name = c['symbol']
                    check(bridge['relocations'][-1]['symbol'].removeprefix('.text.') == name, 'collector symbol')
                    r = m.compare(node, frames, va, name, *funcs[name])
                    check(r == c and 'unwind' in r, 'collector replay')
                    r.update(incoming=incoming(caller, caller+50, va, 'seq'), role='df collect_seq')
                    records.append(r)
                check(m.fee_edges(node, frames, funcs, doc['records'], doc['dependencies']) == doc['fees'],
                      'collector call and data bindings')
    body, offsets = bytearray(), {}
    for r in records:
        b = bytes.fromhex(r.pop('object'))
        if b not in offsets:
            offsets[b] = len(body)
            body.extend(b)
        r['source_offset'] = offsets[b]
        r.update(start=r['frame']['start'], end=r['frame']['end'])
        print(hex(r['frame']['start']), r['role'], r['comparison']['raw_equal_bytes'], len(b),
              'fields', len(r['relocations']), 'offset', r['source_offset'])
    check(len(records) == 7 and len(offsets) == 4, 'unique functions')
    for key,r in sorted(callees.items()):
        print('field callee', key, r['source_length'], r['frame']['end']-int(key,16),
              r.get('comparison',{}).get('raw_equal_bytes','-'), 'qualifies' if 'unwind' in r else 'gap')
    result = dict(target=m.NODE_SHA, parents=parents, records=records, callees=callees, joined=joined)
    for name, data in [('census.json', (json.dumps(result, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print('PASS seven complete FDEs, four source bodies, incoming calls and relocation controls')


if __name__ == '__main__':
    run()

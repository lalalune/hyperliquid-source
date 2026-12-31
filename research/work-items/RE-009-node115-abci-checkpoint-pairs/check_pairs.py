"""Direct comparison of checkpoint map serializers and their two tuple paths."""
from pathlib import Path
from functools import lru_cache
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/'RE-009-node115-abci-checkpoint-fields'
sys.path.insert(0, str(BASE))
from check_fields import (Target, SHA, fields, functions, token, sha, frame, literals,
                          operands, require, compare, inspect, verify_frame)

# (profile, field, item type, direct key and value, buffered key and value)
PATHS = {
    0x22283f0: ('low', 'pgp', 'PriorityGasPaid', 0x2297f40, 0x2bae5b0, 0x22962a0, 0x2bae250),
    0x223a070: ('low', 'er', 'BackstopLiquidatorTokenParams', 0x2294b80, 0x2bbb0b0, 0x2295560, 0x2bbb250),
    0x5290590: ('high', 'pgp', 'PriorityGasPaid', 0x531fe80, 0x547a880, 0x5320910, 0x547aa70),
    0x52a53b0: ('high', 'er', 'BackstopLiquidatorTokenParams', 0x5321a20, 0x537ebf0, 0x5323e50, 0x537e940),
    0x52ce4c0: ('high', 'u', 'BoleUserState', 0x531fe80, 0x548dce0, 0x5320910, 0x548e200),
}
KEYS = {'PriorityGasPaid': ['w', 'u', 'C', 'P'],
        'BackstopLiquidatorTokenParams': ['p', 'P', 'c'], 'BoleUserState': ['o', 't']}
SHARED = {
    0x6355830: '_rjem_malloc', 0x635de30: '_rjem_sdallocx', 0x63f0a50: '_Unwind_Resume',
    0x1681da0: 'panic_const_add_overflow', 0x141e264: 'raw_vec12handle_error',
    0x25e7940: 'write_array_len', 0x25e7c10: 'write_array_len',
    0x57ceba0: 'write_array_len', 0x57cee80: 'write_array_len',
    0x25e9c70: 'write_uint', 0x25e9f10: 'write_uint',
    0x57d00b0: 'write_uint', 0x57cfd20: 'write_uint',
    0x22997f0: 'SerializeTuple$GT$3end', 0x22999e0: 'SerializeTuple$GT$3end',
    0x5324f50: 'SerializeTuple$GT$3end', 0x5325140: 'SerializeTuple$GT$3end',
    0x227e2e0: 'SerializeSeq$GT$3end', 0x5306e90: 'SerializeSeq$GT$3end',
    0x231e050: 'do_reserve_and_handle', 0x5963a10: 'do_reserve_and_handle',
    0x5963650: 'finish_grow', 0x513e180: '4next',
}



LEAVES = {
    **SHARED, 0x2eabb50: 'to_hex_raw',
    0x25e7670: 'write_map_len', 0x25e7540: 'write_map_len',
    0x57ce100: 'write_map_len', 0x57cdfd0: 'write_map_len',
    0x25e8750: 'write_str', 0x25e8bf0: 'write_str',
    0x57cf860: 'write_str', 0x57cf5d0: 'write_str',
    0x25e92f0: 'write_sint', 0x25e8e80: 'write_sint',
    0x4e386d0: 'write_sint', 0x4e38270: 'write_sint',
    0x25e85a0: 'write_f64', 0x4e380c0: 'write_f64',
    0x537f140: 'BackstopLiquidator$GT$9serialize', 0x5184630: 'BucketLimits$GT$9serialize',
    0x5184a30: 'BucketCounter$GT$9serialize', 0x5184f50: 'BucketCounter$GT$9serialize',
    0x5307510: 'collect_str', 0x223a070: 'collect_seq', 0x52a53b0: 'collect_seq',
    0x52ce4c0: 'collect_seq', 0x52aa060: 'collect_seq', 0x52c85f0: 'collect_seq',
}


def leaf_links(t, source, refs, edges, keys):
    calls = []
    for r, name in refs:
        off = r['offset']
        require(r['addend'] == -4 and r['width'] == 4 and source[off:off+4] == bytes(4), 'leaf RELA')
        insn, place = edges[off]
        if r['kind'] == 2:
            require(keys is not None and insn.mnemonic == 'lea', 'untested data reference')
            continue
        dest = t.relative[place] if r['kind'] == 9 else place
        require(r['kind'] in (4, 9) and insn.mnemonic in ('call', 'jmp') and LEAVES[dest] in name,
                'leaf role '+hex(dest))
        calls.append(dict(offset=off, place=place, destination=dest, role=LEAVES[dest]))
    return calls


def metadata(t, paths, sym, address, loc):
    """Check placed EH and the overflow Location, extending verify_paid.py."""
    path, = [p for p in paths if loc.encode() in p.read_bytes() and sym.encode() in p.read_bytes()]
    row = t.fdes[address]
    with path.open('rb') as f:
        e = ELFFile(f)
        syms = e.get_section_by_name('.symtab')

        def symbol(r):
            return syms.get_symbol(r['r_info_sym'])

        fn, = [s for s in syms.iter_symbols() if s.name == sym and s['st_size']]
        require(fn['st_info']['type'] == 'STT_FUNC' and e['e_type'] == 'ET_REL', 'function')
        rels = list(e.get_section_by_name('.rela.eh_frame').iter_relocations())
        pc, = [r for r in rels if symbol(r)['st_shndx'] == fn['st_shndx']]
        data = e.get_section_by_name('.eh_frame').data()
        o = pc['r_offset']-8
        c = o+4-struct.unpack_from('<I', data, o+4)[0]
        per, = [r for r in rels if r['r_offset'] == c+19]
        exc, = [r for r in rels if r['r_offset'] == o+17]
        require(all(r['r_info_type'] == 2 and r['r_addend'] == 0 for r in (per, exc, pc)), 'unwind PC32')
        require(symbol(per).name == 'DW.ref.rust_eh_personality', 'personality')
        got = 0x64efa28
        require(t.relative[got] == 0x5cad7b0, 'personality slot')
        lsda = e.get_section(symbol(exc)['st_shndx'])
        require(lsda.name == '.gcc_except_table.'+sym, 'exception table')
        cie, fde = (bytearray(frame(lambda p, n: data[p:p+n], p)) for p in (c, o))
        struct.pack_into('<i', cie, 19, got-row['cie']-19)
        struct.pack_into('<Ii', fde, 4, row['fde']+4-row['cie'], address-row['fde']-8)
        struct.pack_into('<i', fde, 17, row['lsda']-row['fde']-17)
        require(cie == frame(t.read, row['cie']) and fde == frame(t.read, row['fde']), 'placed frame')
        table = lsda.data()
        require(table[:3] == bytes.fromhex('ffff01') and table[3] < 128, 'LSDA encoding')
        length = 4+table[3]
        require(length in (75, 81) and table[:length] == t.read(row['lsda'], length)
                and not any(table[length:]), 'LSDA bytes')

        location, = [s for s in syms.iter_symbols() if s.name == loc and s['st_size']]
        sec = e.get_section(location['st_shndx'])
        require(location['st_value'] == 0 and location['st_size'] == len(sec.data()) == 24, 'Location')
        ptr, = list(e.get_section_by_name('.rela'+sec.name).iter_relocations())
        require(ptr['r_offset'] == 0 and ptr['r_info_type'] == 1, 'path pointer')
        s = symbol(ptr)
        p = s['st_value']+ptr['r_addend']
        empty, width, line, col = struct.unpack('<QQII', sec.data())
        local = e.get_section(s['st_shndx']).data()[p:p+width]
        require((empty, line, col) == (0, 525, 17) and len(local) == width
                and local.endswith(b'rmp-serde-1.3.0/src/encode.rs'), 'compiler overflow site')
        va = 0x642c1e0 if PATHS[address][0] == 'low' else 0x64a46c8
        require(t.read(va, 24) == struct.pack('<QQII', 0, 61, line, col)
                and t.read(t.relative[va], 61).endswith(b'rmp-serde/src/encode.rs'), 'native overflow site')
        return dict(cie=cie.hex(), fde=fde.hex(), lsda=table[:length].hex(),
                    personality_slot=got, location=va, line=line, column=col)


def audit(t, root):
    info = json.loads((BASE/'records.json').read_bytes())
    blob = (BASE/'bodies.bin').read_bytes()
    inputs = {str(p.relative_to(root)):sha(p.read_bytes()) for p in sorted((root/'probe').rglob('*')) if p.is_file()}
    profiles = {}
    outputs = {}
    results = []
    for profile in ('low', 'high'):
        paths = sorted((root/profile).glob('app-*.rcgu.o'))
        inputs[profile+'/Cargo.toml'] = sha((root/profile/'Cargo.toml').read_bytes())
        fs = fields(paths)
        for r in info['records']:
            obj = fs[r['key']]
            i = r['source_offset']
            require(obj['code'] == blob[i:i+r['end']-r['start']] and obj['slots'] == r['relocations']
                    and obj['roles'] == [b['role'] for b in r['bindings']], 'outer field')
            verify_frame(t, r['start'], obj['cie'], obj['fde'])
        profiles[profile] = paths, fs

    @lru_cache(None)
    def resolve(profile, stem):
        obj, = functions(profiles[profile][0], stem)
        require(token(obj[0]) == stem, 'helper definition')
        return obj

    def helper(profile, obj, role):
        s, = [name for _, name in obj[2] if role in name]
        return resolve(profile, token(s))

    def record(profile, addr, obj, label, keys=None):
        identity = profile+'_'+hex(addr)
        sym, source, refs = obj
        slots = [r for r, _ in refs]
        actual = t.body(addr)
        outcome = compare(source, actual, slots) if len(source) == len(actual) else None
        matched = bool(outcome and outcome['relocation_qualified'])
        row = dict(profile=profile, label=label, start=addr, end=addr+len(actual), symbol=token(sym),
                   source=source.hex(), source_sha256=sha(source), target_sha256=sha(actual),
                   relocations=slots, comparison=outcome, matched=matched)
        if matched:
            row['target'] = actual.hex()
            row['frame'] = t.fdes[addr]
            edges = operands(t.disassemble(addr, actual), addr, addr+len(actual))
            require(list(edges) == [r['offset'] for r in slots], 'reference offsets')
            require(not compare(source, bytes([actual[0]^1])+actual[1:], slots)['relocation_qualified'], 'fixed bit')
            if addr in PATHS:
                loc, = [name for r, name in refs if r['kind'] == 2]
                row.update(metadata(t, profiles[profile][0], sym, addr, loc))
            else:
                row['calls'] = leaf_links(t, source, refs, edges, keys)
                _, (cie, fde) = inspect(profiles[profile][0], sym, set())
                row.update(cie=cie.hex(), fde=verify_frame(t, addr, cie, fde))
            if keys is not None:
                names = {name for r, name in refs if r['kind'] == 2}
                data = literals(profiles[profile][0], names)
                seq = []
                for r, name in refs:
                    if r['kind'] == 2:
                        i, place = edges[r['offset']]
                        k = data[name]
                        require(i.mnemonic == 'lea' and t.read(place, len(k)) == k.encode(), 'key '+k)
                        seq.append(k)
                require(seq == keys, 'wire key order '+label)
                row['keys'] = seq
        else:
            require(profile == 'high' and addr == 0x537ebf0 and len(source) == 411,
                    'body mismatch '+label+' '+hex(addr))
        require(outputs.setdefault(identity, row) == row, 'conflicting body')
        return identity

    for addr, (profile, field, value_type, key, value, buffered_key, buffered_value) in PATHS.items():
        _, fs = profiles[profile]
        pt = fs['pt']['symbols']
        pool = fs['blp']['symbols']
        if field == 'pgp':
            parent = 0x2ce7b40 if profile == 'low' else 0x5676590
            obj = resolve(profile, pt['collect_seq'])
        elif field == 'er':
            wrapper = resolve(profile, pool['b'])
            parent = 0x2bbb8d0 if profile == 'low' else 0x537f140
            if profile == 'high':
                record(profile, 0x5678fb0, wrapper, 'b', ['b'])
            backstop = helper(profile, wrapper, 'BackstopLiquidator$GT$9serialize')
            record(profile, parent, backstop, 'backstop', ['e', 'er'])
            obj = helper(profile, backstop, '11collect_seq')
        else:
            parent = 0x5677e30
            users = resolve(profile, pool['u'])
            record(profile, parent, users, 'user field', ['u'])
            obj = helper(profile, users, '11collect_seq')
        n = t.body(parent)
        calls = operands(t.disassemble(parent, n), parent, parent+len(n))
        site, = [i.address for i, dest in calls.values() if dest == addr and i.mnemonic == 'call']
        identity = record(profile, addr, obj, field)
        item = outputs[identity]
        actual = bytes.fromhex(item['target'])
        edges = operands(t.disassemble(addr, actual), addr, item['end'])
        roles = dict(SHARED)
        for a in (key, buffered_key):
            roles[a] = 'SerializeTuple$GT$17serialize_element'
        for a in (value, buffered_value):
            roles[a] = value_type+'$GT$9serialize'
        names, links, entries = {}, [], []
        for r, name in obj[2]:
            off = r['offset']
            i, place = edges[off]
            require(r['addend'] == -4 and r['width'] == 4 and obj[1][off:off+4] == bytes(4), 'RELA')
            dest = t.relative[place] if r['kind'] == 9 else place
            if r['kind'] == 2:
                require(place == item['location'] and i.mnemonic == 'lea', 'panic location')
                role = 'encode.rs'
            else:
                role = roles[dest]
                require(r['kind'] in (4, 9) and i.mnemonic == 'call' and role in name
                        and names.setdefault(name, dest) == dest, 'role '+role)
            links.append(dict(offset=off, site=i.address, role=role, place=place, destination=dest))
            if dest in (key, buffered_key, value, buffered_value):
                child = resolve(profile, token(name))
                keys = KEYS[value_type] if dest == value and dest != 0x537ebf0 else None
                label = 'key' if dest in (key, buffered_key) else value_type
                entries.append(record(profile, dest, child, label, keys))
                bad = bytearray(actual)
                bad[off] ^= 1
                require(compare(obj[1], bad, item['relocations'])['relocation_qualified']
                        and operands(t.disassemble(addr, bytes(bad)), addr, item['end'])[off][1] != dest,
                        'wrong key/value destination')
        require([outputs[x]['start'] for x in entries] == [key, value, buffered_key, buffered_value], 'tuple order')
        results.append(dict(sequence=identity, parent=parent, site=site, entries=entries, links=links))

    # Cross-profile control. The 8-unit direct parameter writer has a different
    # branch layout. The 16-unit typed copy binds the same three keys.
    single = resolve('low', outputs['low_0x2bbb0b0']['symbol'])
    record('low', 0x537ebf0, single, 'BackstopLiquidatorTokenParams', KEYS['BackstopLiquidatorTokenParams'])
    for dest, child, role, kind, keys in [
            (0x56737a0, 0x5184630, 'limits', 'BucketLimits', ['n', 'm']),
            (0x5677190, 0x5184a30, 'uobc', 'BucketCounter', ['n', 't'])]:
        wrapper = resolve('high', profiles['high'][1]['blp']['symbols'][role])
        record('high', dest, wrapper, role, ['uobc'] if role == 'uobc' else None)
        n = t.body(dest)
        edges = operands(t.disassemble(dest, n), dest, dest+len(n))
        require(any(i.mnemonic == 'jmp' and d == child for i, d in edges.values()), 'bucket tail')
        record('high', child, helper('high', wrapper, kind+'$GT$9serialize'), kind, keys)
    return dict(node115=SHA, inputs=inputs, paths=results, bodies=outputs)


def main(out, save):
    t = Target()
    print('RE-009 #3923 node #115', SHA)
    require((out/'first').resolve() != (out/'second').resolve(), 'build roots')
    report = audit(t, out/'first')
    require(report == audit(t, out/'second'), 'non-reproducible results')
    for path in report['paths']:
        item = report['bodies'][path['sequence']]
        print(hex(path['site']), '->', hex(item['start']), item['label'], len(path['links']), 'references',
              len(bytes.fromhex(item['lsda'])), 'LSDA bytes')
    for key, row in report['bodies'].items():
        c = row['comparison']
        print(key, row['label'], len(row['source'])//2, row['end']-row['start'],
              'raw', c and c['raw_equal_bytes'], 'fixed', c and c['equal_non_relocation_bytes'], row['matched'])
    path = HERE/'pairs.json'
    if save:
        path.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    require(json.loads(path.read_bytes()) == report, 'saved capture')
    print(sha(path.read_bytes()), path.name)


if __name__ == '__main__':
    main(Path(sys.argv[1]), sys.argv[2:] == ['--save'])

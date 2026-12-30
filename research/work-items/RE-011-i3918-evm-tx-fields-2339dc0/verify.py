"""Rebuild the inner writers and verify the parent call sites and tail calls."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3918-evm-tx-write-2331bf0'
spec = importlib.util.spec_from_file_location('dispatch', PARENT / 'verify.py')
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)
ROOT, SHA = dispatch.ROOT, dispatch.SHA
digest, build, check = dispatch.digest, dispatch.build, dispatch.check
FIELDS = dict(destination='address', hashes='blob_values', access='newtype',
              recipient='kind', amount='value', blob_fee='big', authorizations='auth_values')
LEAVES = dict(address=0x298ac30, blob_values=0x21fde40, newtype=0x226c670,
              kind=0x26e5610, value=0x29fe6a0, big=0x2968180, auth_values=0x2258060)


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def extract(obj, name):
    symbols = obj.get_section_by_name('.symtab')
    func, = (s for s in symbols.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'
             and s.name.startswith(f'_ZN2tx{len(name)}{name}17h'))
    sec = obj.get_section(func['st_shndx'])
    body = sec.data()
    check(func['st_value'] == 0 and func['st_size'] == len(body), 'partial function')
    table, = (s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA'
              and s['sh_info'] == func['st_shndx'])
    relocs = []
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        section = obj.get_section(sym['st_shndx'])
        check(r['r_addend'] == -4, 'unexpected addend')
        entry = dict(offset=r['r_offset'], width=4, addend=-4, kind=r['r_info_type'],
                     object_symbol=sym.name or section.name)
        if section.name.startswith('.rodata.'):
            # maxFeePerBlobGas occupies one named 16-byte object in a
            # pooled constant section. Section symbols denote whole keys.
            offset = sym['st_value']
            size = sym['st_size'] if sym.name else section['sh_size']
            check(size and offset+size <= section['sh_size'], 'literal bounds')
            entry['data'] = section.data()[offset:offset+size].hex()
        else:
            check(sym['st_value'] == 0, 'callee offset')
        relocs.append(entry)
    return body, relocs


def compare(node, obj):
    ends = {r['start']: r['end'] for r in dispatch.eh_frame_records(node)[1]}
    parents = json.loads((PARENT / 'records.json').read_text())
    records, bindings, bodies = [], {}, bytearray()
    for name, leaf in FIELDS.items():
        start = dispatch.CALLS[name]
        callers = []
        for parent in parents['records']:
            for entry in parent['relocations']:
                if parents['bindings'][entry['object_symbol']] != start:
                    continue
                call = parent['start'] + entry['offset'] - 1
                check(node[call-4096] == 0xe8 and
                      dispatch.dest(node, call-4095, 4096) == start, 'caller')
                callers.append(call)
        check(callers, 'missing caller')
        body, relocs = extract(obj, name)
        end = ends[start]
        target = node[start-4096:end-4096]
        check(len(body) == len(target), 'extent')
        covered, roles = set(), set()
        for r in relocs:
            off, sym = r['offset'], r['object_symbol']
            check(3 <= off <= len(body)-4 and body[off:off+4] == bytes(4), 'operand')
            check(not covered.intersection(range(off, off+4)), 'overlap')
            covered.update(range(off, off+4))
            dest = dispatch.dest(target, off, start)
            check(bindings.setdefault(sym, dest) == dest and
                  len(set(bindings.values())) == len(bindings), 'non-bijective binding')
            if 'data' in r:
                check(r['kind'] == 2 and body[off-3:off] in
                      (b'\x48\x8d\x35', b'\x48\x8d\x05', b'\x48\x8d\x15'), 'key LEA')
                literal = bytes.fromhex(r['data'])
                check(literal and node[dest:dest+len(literal)] == literal, 'key literal')
            else:
                check(r['kind'] == 4, 'expected PLT32')
                if body[off-1] == 0xe8:
                    role, expected = 'key', dispatch.CALLS['key']
                else:
                    check(body[off-1] == 0xe9 or body[off-2:off] == b'\x0f\x84', 'tail jump')
                    role, expected = leaf, LEAVES[leaf]
                check(f'_ZN2tx{len(role)}{role}17h' in sym and dest == expected, 'wrong callee')
                roles.add(role)
        check(roles == {'key', leaf}, 'missing edge')
        diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
        check(covered.issuperset(diffs), f'{name} non-relocation diffs {set(diffs)-covered}')
        records.append(dict(name=name, variant=name, start=start, end=end, callers=callers,
                            target_sha256=digest(target), source_body_sha256=digest(body),
                            source_offset=len(bodies), raw_equal=len(body)-len(diffs),
                            raw_diff_offsets=diffs, non_reloc_diffs=0, relocations=relocs))
        bodies.extend(body)
    return dict(node_sha256=SHA, bindings=bindings, records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.parse_args()
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(node) == SHA, 'node digest')
    print('node115', SHA)
    (ROOT / 'work').mkdir(exist_ok=True)
    src = (HERE / 'tx.rs').read_text()
    report, bodies = compare(node, build(src))
    for r in report['records']:
        print(r['name'], hex(r['start']), r['end']-r['start'], 'bytes, raw equal',
              r['raw_equal'], 'relocations', len(r['relocations']), 'non-reloc diffs 0')
    print('distinct destinations', len(report['bindings']))
    for old, new, reason in [('kind(v, s)', 'address(v.first_chunk().unwrap(), s)', 'non-bijective binding'),
                             ('"AccessList"', '"AccessLost"', 'key literal')]:
        check(old in src, 'missing control')
        try:
            variant = src.replace(old, new)
            compare(node, build(variant))
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_214_2134), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()

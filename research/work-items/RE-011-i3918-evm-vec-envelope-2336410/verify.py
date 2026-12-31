"""Rebuild the signed transaction Vec envelope, including its five way dispatch."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3918-evm-tx-write-2331bf0'
spec = importlib.util.spec_from_file_location('dispatch', PARENT / 'verify.py')
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)
ROOT, SHA = dispatch.ROOT, dispatch.SHA
digest, build, check = dispatch.digest, dispatch.build, dispatch.check
START, END = 0x2336410, 0x2336a72
TAGS = ('legacy', 'tx2930', 'tx1559', 'tx4844', 'tx7702')
CALLS = dict(signature=0x298e9f0, reserve=0x231e050, legacy=0x2331e60, tx2930=0x2332ac0,
             tx1559=0x23326f0, tx4844=0x2333450, tx7702=0x2333850)
# Variant key immediates and direct calls identified in the two Vec dispatch packets.
SITES = (0x23365a8, 0x2336780, 0x2336698, 0x233670c, 0x2336620)


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def jump_table(node, obj, symbol, addr):
    # Each table relocation encodes a label relative to the table base.
    # R_X86_64_PC32 gives S + A - P, so A minus the slot offset is the
    # label's position in the function. Compare offsets without linking.
    table = obj.get_section_by_name(symbol)
    check(table.data() == bytes(20), 'table size or contents')
    index = obj.get_section_index(symbol)
    rela, = (s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA'
             and s['sh_info'] == index)
    symbols = obj.get_section_by_name('.symtab')
    check(rela.num_relocations() == 5, 'table extent')
    rows = []
    for i, r in enumerate(rela.iter_relocations()):
        ref = symbols.get_symbol(r['r_info_sym'])
        text = obj.get_section(ref['st_shndx'])
        check(text.name == symbol.replace('.rodata.', '.text.') and
              ref['st_value'] == 0 and ref['st_info']['type'] == 'STT_SECTION' and
              r['r_info_type'] == 2 and r['r_offset'] == 4*i, 'table relocation')
        label = r['r_addend'] - 4*i
        displacement, = struct.unpack_from('<i', node, addr + 4*i)
        actual = addr + displacement
        check(0 <= label < END-START and actual-START == label, 'jump table mismatch')
        rows.append(dict(tag=i, name=TAGS[i], object_section=text.name,
                         addend=r['r_addend'], offset=4*i, label_offset=label,
                         node_displacement=displacement, target=actual))
    return rows


def compare(node, obj):
    (extent,) = (r['end'] for r in dispatch.eh_frame_records(node)[1] if r['start'] == START)
    check(extent == END, 'FDE extent')
    body, relocs = dispatch.extract(obj, 'envelope')
    target = node[START-4096:END-4096]
    check(len(body) == len(target), 'object extent')
    covered, bindings, calls, table = set(), {}, {}, []
    for r in relocs:
        off, sym = r['offset'], r['object_symbol']
        check(3 <= off <= len(body)-4 and body[off:off+4] == bytes(4), 'operand')
        check(not covered.intersection(range(off, off+4)), 'overlap')
        covered.update(range(off, off+4))
        addr = dispatch.dest(target, off, START)
        check(bindings.setdefault(sym, addr) == addr and
              len(set(bindings.values())) == len(bindings), 'non-bijective binding')
        if 'data' in r:
            check(r['kind'] == 2 and sym.startswith('.rodata._ZN2tx8envelope') and
                  body[off-3:off] == b'\x48\x8d\x0d' and addr == 0x5ea7d0, 'table LEA')
            table = jump_table(node, obj, sym, addr)
        else:
            check(r['kind'] == 4 and body[off-1] == 0xe8, 'expected direct call')
            if 'RawVecInner' in sym and 'do_reserve_and_handle' in sym:
                role = 'reserve'
            else:
                role, = (k for k in CALLS if f'_ZN2tx{len(k)}{k}17h' in sym)
            check(addr == CALLS[role], 'wrong callee')
            calls[START+off-1] = role
    check(len(bindings) == 8 and len(calls) == 26 and len(relocs) == 28 and
          calls[0x23364b7] == 'signature' and len(table) == 5, 'missing edges')
    for row, call in zip(table, SITES):
        name = row['name']
        variant = dispatch.BODIES[name][3]
        key = variant.encode()
        tail = b'\xc7\x44\x31\x03' + key[3:]
        if name == 'legacy':
            tail = b'\x66\xc7\x44\x31\x04' + key[4:]
        stores = tail + b'\xc7\x04\x31' + key[:4]
        end = call - START - 17
        check(row['target'] < call and calls[call] == name and
              target[end-len(stores):end] == stores, 'variant path')
        row.update(variant=variant, call=call)
    diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
    check(covered.issuperset(diffs), 'non-relocation difference')
    record = dict(variant='Signed', start=START, end=END, source_offset=0,
                  target_sha256=digest(target), source_body_sha256=digest(body),
                  raw_equal=len(body)-len(diffs), raw_diff_offsets=diffs, non_reloc_diffs=0,
                  relocations=relocs, jump_table=table)
    return dict(node_sha256=SHA, bindings=bindings, records=[record]), body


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
    r, = report['records']
    print(hex(START), len(bodies), 'bytes, raw equal', r['raw_equal'],
          'relocations', len(r['relocations']), 'non-reloc diffs 0')
    print('distinct destinations', len(report['bindings']))
    for row in r['jump_table']:
        print(row['tag'], row['variant'], hex(row['label_offset']), hex(row['target']))
    for old, new, reason in [
        ('header(s, 2)', 'header(s, 3)', 'non-relocation difference'),
        ('"signature"', '"Signature"', 'non-relocation difference'),
        ('s.named as u8 == 1', 's.named', 'non-relocation difference'),
        ('variant(v, s, "Eip2930", tx2930),\n        Tx::Eip1559(v) => variant(v, s, "Eip1559", tx1559)',
         'variant(v, s, "Eip2930", tx1559),\n        Tx::Eip1559(v) => variant(v, s, "Eip1559", tx2930)',
         'wrong callee'),
    ]:
        check(old in src, 'missing control')
        try:
            compare(node, build(src.replace(old, new)))
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', repr(new), reason)
        else:
            raise ValueError('control passed')
    # Exercise the table check independently of body size and key checks.
    old = 'variant(v, s, "Legacy", legacy)'
    altered = build(src.replace(old, '{ string(s, "test"); ' + old + ' }'))
    tab, = (s.name for s in altered.iter_sections() if s.name.startswith('.rodata._ZN2tx8envelope'))
    addr, = (a for k, a in report['bindings'].items() if k.startswith('.rodata._ZN2tx8envelope'))
    try:
        jump_table(node, altered, tab, addr)
    except ValueError as exc:
        check(str(exc) == 'jump table mismatch', str(exc))
        print('rejected extra Legacy key in isolated table comparison:', exc)
    else:
        raise ValueError('table control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()

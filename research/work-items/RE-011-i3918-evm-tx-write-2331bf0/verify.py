"""Static #115 transaction Write dispatch comparison. Never link target operands."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# start, dispatcher call site, variant key LEA, variant
BODIES = {
    'legacy': (0x2331bf0, 0x2336bc4, 0x2336b9b, 'Legacy'),
    'tx1559': (0x2332430, 0x2336c6c, 0x2336c43, 'Eip1559'),
    'tx2930': (0x2332eb0, 0x2336d01, 0x2336cdc, 'Eip2930'),
    'tx4844': (0x2333150, 0x2336cb8, 0x2336c93, 'Eip4844'),
    'tx7702': (0x2333c30, 0x2336c18, 0x2336bef, 'Eip7702'),
}
# Family A of evm-tx-rmp-struct-serializers-115/roles.tsv, checked per call.
CALLS = dict(map=0x25e7670, array=0x25e7940, key=0x25e8750, chain=0x2967a00,
             small=0x29fe9c0, big=0x2968180, kind=0x26e5610, amount=0x233b370,
             input=0x233a820, recipient=0x233af30, access=0x233a0e0,
             destination=0x2339dc0, hashes=0x233a080, blob_fee=0x233b8a0,
             authorizations=0x233bc40)


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(src):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        path = Path(tmp)
        (path / 'tx.rs').write_text(src)
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=bin',
                        '--emit=obj', '-O', '-Ccodegen-units=1', 'tx.rs'], cwd=tmp, check=True)
        return ELFFile(io.BytesIO((path / 'tx.o').read_bytes()))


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
        check(sym['st_value'] == 0 and r['r_addend'] == -4, 'unexpected addend')
        entry = dict(offset=r['r_offset'], width=4, addend=-4, kind=r['r_info_type'],
                     object_symbol=sym.name or section.name)
        if section.name.startswith('.rodata.'):
            entry['data'] = section.data().hex()
        relocs.append(entry)
    return body, relocs


def dest(data, off, base):
    return base + off + 4 + struct.unpack_from('<i', data, off)[0]


def qualify(node, start, end, body, relocs, bindings, calls):
    target = node[start-0x1000:end-0x1000]
    check(len(body) == len(target), 'extent')
    covered = set()
    for r in relocs:
        off, sym = r['offset'], r['object_symbol']
        check(3 <= off <= len(body)-4 and body[off:off+4] == bytes(4), 'operand')
        check(not covered.intersection(range(off, off+4)), 'overlap')
        covered.update(range(off, off+4))
        addr = dest(target, off, start)
        check(bindings.setdefault(sym, addr) == addr and
              len(set(bindings.values())) == len(bindings), 'non-bijective binding')
        if 'data' in r:
            check(r['kind'] == 2 and body[off-3:off] in (b'\x48\x8d\x35', b'\x48\x8d\x15'),
                  'expected key LEA')
            literal = bytes.fromhex(r['data'])
            check(literal and node[addr:addr+len(literal)] == literal, 'key literal')
        else:
            check(r['kind'] == 4 and body[off-1] == 0xe8, 'expected direct call')
            role, = (k for k in calls if f'_ZN2tx{len(k)}{k}17h' in sym)
            check(addr == calls[role], 'wrong callee')
    diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
    check(covered.issuperset(diffs), 'non-relocation difference')
    return dict(start=start, end=end, target_sha256=digest(target), source_body_sha256=digest(body),
                raw_equal=len(body)-len(diffs), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs)


def compare(node, obj):
    ends = {r['start']: r['end'] for r in eh_frame_records(node)[1]}
    check(ends[0x2336a80] == 0x2336d51, 'dispatcher')
    records, bindings, bodies = [], {}, bytearray()
    for name, (start, call, lea, variant) in BODIES.items():
        check(node[call-4096] == 0xe8 and dest(node, call-4095, 4096) == start, 'caller')
        key = dest(node, lea-4093, 4096)
        check(node[lea-4096:lea-4093] == b'\x48\x8d\x35' and
              node[lea-4089:lea-4084] == b'\xba'+struct.pack('<I', len(variant)) and
              node[key:key+len(variant)] == variant.encode(), 'variant')
        body, relocs = extract(obj, name)
        row = qualify(node, start, ends[start], body, relocs, bindings, CALLS)
        records.append(dict(row, name=name, variant=variant, call=call, key_va=key,
                            source_offset=len(bodies)))
        bodies.extend(body)
    return dict(node_sha256=SHA, bindings=bindings, records=records), bytes(bodies)


def controls(node, src):
    for old, new, reason in [('header(s, 9)?', 'header(s, 8)?', 'non-relocation difference'),
                             ('"maxFeePerGas"', '"maxFeePerGAs"', 'key literal')]:
        check(old in src, 'missing control')
        body, relocs = extract(build(src.replace(old, new)), 'tx1559')
        try:
            qualify(node, 0x2332430, 0x23326e3, body, relocs, {}, CALLS)
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')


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
        print(r['variant'], hex(r['start']), r['end']-r['start'], 'bytes, raw equal',
              r['raw_equal'], 'relocations', len(r['relocations']), 'non-reloc diffs 0')
    print('distinct destinations', len(report['bindings']))
    controls(node, src)
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_221_0104), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()

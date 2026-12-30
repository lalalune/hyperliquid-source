"""RE-011 #3922. Compare the unlinked Rust system transaction builder with node #115 at 0x232dff0. MIT."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, LSDA, CALLER = 0x232dff0, 0x232e7c5, 0x210b0c, 0x2a0bdc8
SECTION = '.text._ZN4rows5build17'
# Slot, symbol text, resolved destination (None for the memcpy import).
GOT = {
    0x64df508: ('memcpy', None),
    0x64e22b8: ('TransactionSignedWire', 0x176d6c0),
    0x64e21e8: ('8grow_one', 0x16e0b70),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
}
DIRECT = {
    0x29ba3d0: 'LockId5scope',
    0x22da790: '7tx_hash',
    0x16ef450: '16from_transaction',
    0x2310540: 'Vec$LT$alloy_primitives..log..Log',
    0x2828870: 'IntoIter$LT$wire..SystemTx',
    0x23046c0: 'drop_in_place$LT$rows..Body$',
    0x43ccd70: 'OnceCell$LT$T$GT$10initialize',
    0x2312560: 'Vec$LT$wire..SystemTx',
    0x23012b0: 'TxEip4844Variant',
    0x23001a0: 'EthereumTxEnvelope$LT$alloy_consensus..transaction..eip4844..TxEip4844$GT$',
    0x23130f0: 'Vec$LT$alloy_rpc_types_eth..transaction..Transaction',
    0x230bc40: 'drop_in_place$LT$rows..Block$',
    0x63f0a50: '_Unwind_Resume',
}
POOL = {0x4507f0: '05' + '00' * 15, 0x450f20: '22' * 16}
LABEL, TABLES, LOCATION = 0x5eb259, 0x5ea758, 0x642dc60


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def rela(elf, section):
    table = elf.get_section_by_name('.rela' + section.name)
    symbols = elf.get_section(table['sh_link'])
    for row in table.iter_relocations():
        sym = symbols.get_symbol(row['r_info_sym'])
        yield row, sym, sym.name or elf.get_section(sym['st_shndx']).name


def frame(blob, offset):
    """Return the augmentation length and call frame program of the FDE at offset."""
    size = struct.unpack_from('<I', blob, offset)[0]
    aug = blob[offset + 16]
    check(aug < 128, 'augmentation length')
    program = blob[offset + 17 + aug:offset + 4 + size]
    return dict(augmentation=aug, program=program.rstrip(b'\0').hex())


def build(harness, target):
    from elftools.elf.elffile import ELFFile
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-q', '-j4',
                    '--', '-Csave-temps'], cwd=harness, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0'))
    result = []
    for path in (target / 'release/deps').glob('sysrows-*.rcgu.o'):
        with path.open('rb') as handle:
            elf = ELFFile(handle)
            for sec in elf.iter_sections():
                if sec.name.startswith(SECTION):
                    result.append(extract(elf, sec))
    check(len(result) == 1, 'one compiled body')
    return result[0]


def extract(elf, section):
    fields, data = [], {}
    for row, sym, name in rela(elf, section):
        fields.append(dict(offset=row['r_offset'], type=row['r_info_type'], width=4,
                           addend=row['r_addend'], symbol=name))
        if row['r_info_type'] != 2:
            continue
        sec = elf.get_section(sym['st_shndx'])
        if sec.name.startswith('.rodata.cst16'):
            data[name] = dict(pool=sec.data()[sym['st_value']:][:16].hex())
        elif sec.name.startswith('.rodata._ZN4rows5build'):
            rows = list(rela(elf, sec))
            check(sec.data() == bytes(40) and [r['r_offset'] for r, _, _ in rows] == list(range(0, 40, 4))
                  and all(r['r_info_type'] == 2 and n == section.name for r, _, n in rows), 'switch relocations')
            # Entry = arm - table, stored as section + addend with addend = arm + entry offset in its table.
            data[name] = dict(arms=[r['r_addend'] - r['r_offset'] % 20 for r, _, _ in rows])
        elif sec.name.startswith('.rodata.'):
            data[name] = dict(text=sec.data().decode())
        else:
            (slot, ptr, _), = rela(elf, sec)
            length, line, column = struct.unpack_from('<QII', sec.data(), 8)
            path = elf.get_section(ptr['st_shndx']).data()[ptr['st_value'] + slot['r_addend']:][:length]
            check(sec.name.startswith('.data.rel.ro.') and len(sec.data()) == 24 and slot['r_info_type'] == 1,
                  'Location object')
            data[name] = dict(location=[path.decode(), line, column])
    table = elf.get_section_by_name('.gcc_except_table' + section.name[5:])
    check(not elf.get_section_by_name('.rela' + table.name), 'LSDA relocation')
    unwind = elf.get_section_by_name('.eh_frame')
    site, = [r['r_offset'] for r, s, n in rela(elf, unwind) if r['r_info_type'] == 2 and n == section.name]
    return section.data(), dict(fields=fields, objects=data, lsda=table.data().hex(),
                                frame=frame(unwind.data(), site - 8))


def target():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(image) == SHA, 'target digest')
    secs = sections(image)

    def raw(va, length):
        s = next(s for s in secs if s['address'] and s['address'] <= va
                 and va + length <= s['address'] + s['size'])
        i = va - s['address'] + s['offset']
        return image[i:i+length]

    fde, = [f for f in eh_frame_records(image, secs)[1] if f['start'] == START]
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    dyn = {a: b for a, t, b in struct.iter_unpack('<QQq', raw(rd['address'], rd['size'])) if t == 8}
    # The index row of the binary search table leads to the raw FDE.
    hdr = next(s for s in secs if s['name'] == '.eh_frame_hdr')
    rows = struct.iter_unpack('<ii', raw(hdr['address'] + 12, hdr['size'] - 12))
    at, = [hdr['address'] + f for pc, f in rows if hdr['address'] + pc == START]
    unwind = frame(raw(at, 4 + struct.unpack('<I', raw(at, 4))[0]), 0)
    return raw, fde, dyn, unwind


def validate(source, image):
    raw, fde, dyn, unwind = image
    code, meta = source
    body = raw(START, END - START)
    check(fde['end'] == END and len(code) == END - START, 'FDE extent')
    lsda = bytes.fromhex(meta['lsda'])
    check(fde['lsda'] == LSDA and raw(LSDA, len(lsda)) == lsda, 'LSDA')
    check(meta['frame'] == unwind, 'call frame program')
    check(raw(CALLER, 5) == b'\xe8' + struct.pack('<i', START - CALLER - 5), 'caller')
    fields = meta['fields']
    stats = compare(code, body, fields)
    check(stats['relocation_qualified'], 'difference outside relocations')
    forward, reverse, mapping = {}, {}, []
    for field in fields:
        off, sym, kind, addend = (field[k] for k in ('offset', 'symbol', 'type', 'addend'))
        check(field['width'] == 4 and code[off:off+4] == bytes(4), 'unlinked field')
        dest = START + off + struct.unpack_from('<i', body, off)[0] - addend
        check(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym, 'bijection')
        check(addend == -4 or (dest == TABLES and addend == 16), 'addend')
        obj = meta['objects'].get(sym)
        if dest in GOT:
            label, resolved = GOT[dest]
            check(kind == 9 and label in sym and dyn.get(dest) == resolved, 'GOT binding')
        elif dest in DIRECT:
            check(kind == 4 and DIRECT[dest] in sym, 'direct binding')
        elif dest in POOL:
            check(kind == 2 and obj['pool'] == POOL[dest] == raw(dest, 16).hex(), 'pool')
        elif dest == LABEL:
            check(kind == 2 and obj['text'].encode() == raw(dest, len(obj['text'])), 'label')
            size = body.index(struct.pack('<I', len(obj['text'])), off)
            check(size - off < 24, 'label length')
        elif dest == TABLES:
            arms = struct.unpack('<10i', raw(dest, 40))
            check(kind == 2 and obj['arms'] == [dest + i // 5 * 20 + a - START for i, a in enumerate(arms)],
                  'switch arms')
        else:
            check(kind == 2 and dest == LOCATION and len(obj['location']) == 3, 'unknown operand')
            slot, length, line, column = struct.unpack('<QQII', raw(dest, 24))
            path = raw(dyn[dest], length).decode()
            location = dict(target=[path, line, column], harness=obj['location'], equal=False)
            check(slot == 0 and location['target'] == ['evm_rpc/src/evm_store.rs', 627, 32], 'node Location')
        mapping.append(dict(offset=off, destination=hex(dest)))
    check(set(reverse) == set(GOT) | set(DIRECT) | set(POOL) | {LABEL, TABLES, LOCATION}, 'destination set')
    print(f'{START:#x}..{END:#x}: {len(code)} B, {stats["raw_equal_bytes"]} raw equal, {len(fields)} fields, '
          f'{len(reverse)} bindings, 10 switch arms, {len(lsda)} B LSDA, call frame program equal, '
          '0 non-relocation diffs')
    return dict(name='build', start=START, end=END, callers=[hex(CALLER)], lsda_va=hex(LSDA),
                source_body_sha256=digest(code), target_body_sha256=digest(body),
                raw_equal_bytes=stats['raw_equal_bytes'], raw_difference_offsets=stats['raw_difference_offsets'],
                relocation_qualified=True, relocation_map=mapping, location=location, compiler=meta)


def measure(source):
    return source[0], dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA,
                           windows=[validate(source, target())])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true', help='rebuild and replace the committed records')
    args = parser.parse_args()
    if args.rebuild or args.write:
        with tempfile.TemporaryDirectory() as td:
            source = build(HERE / 'harness', Path(td))
    else:
        source = ((HERE / 'body.bin').read_bytes(),
                  json.loads((HERE / 'records.json').read_text())['windows'][0]['compiler'])
    body, records = measure(source)
    if args.write:
        (HERE / 'body.bin').write_bytes(body)
        (HERE / 'records.json').write_text(json.dumps(records, separators=(',', ':')) + '\n')
        return
    check((body, records) == ((HERE / 'body.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104)),
          'committed evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', SHA)


if __name__ == '__main__':
    main()

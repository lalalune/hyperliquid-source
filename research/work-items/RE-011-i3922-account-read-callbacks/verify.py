"""RE-011 #3922. Compare three independently compiled unlinked Rust sections with node #115."""
import argparse
from contextlib import ExitStack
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
# transaction_count is a control: the same source must keep reproducing the window registered by
# RE-011-i3922-transaction-count-read. Only the other two are registered by this packet.
READS = {
    'balance': (0x2a3e430, 0x2a3eb51, 2433376, [0x2a2b975, 0x2a2c0a4]),
    'storage': (0x2a39b80, 0x2a3a2c0, 2432568, [0x2a1f49d, 0x2a1fbc4]),
    'transaction_count': (0x2a47710, 0x2a47da3, 2435036, [0x2a255e0, 0x2a25cf6]),
}

GOT = {
    0x64df4a0: ('sdallocx', 0x635de30),
    0x64e0fd8: ('16lock_shared_slow', 0x5bb1a60),
    0x64e0fe8: ('18unlock_shared_slow', 0x5bb2110),
    0x64e1028: ('sample_one_in', 0x1562120),
    0x64e7058: ('sampler6record', 0x4771f70),
    0x64e0918: ('sampler4MODE', 0x64f06c0),
    0x64df9f0: ('Once4call', 0x5c87d50),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
}
LOOKUP = {0x64e7060: ('sampler7storage', 0x43c89a0)}
DIRECT = {0x5c842e0: 'Timespec3now', 0x5c84210: 'sub_timespec', 0x63f0a50: '_Unwind_Resume', 0x3d48970: 'rpc_read6lookup'}
CALLEE = {'balance': 0x3d48970, 'transaction_count': 0x3d48970, 'storage': 0x64e7060}
DATA = {0x451210: 16, 0x450170: 16, 0x458d50: 8, 0x459010: 8, 0x459608: 8}
OBJECTS = {0x6411220: [24, 32], 0x6411248: [0], 0x63fe250: [24, 32],
           0x63fe278: [0], 0x64f01c0: [0], 0x64f06c0: [0]}


def _strict_object_pairs_220_0034(pairs):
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


def symbol_name(elf, sym):
    return sym.name or elf.get_section(sym['st_shndx']).name


def relocations(elf, section):
    table = elf.get_section_by_name('.rela' + section.name)
    symbols = elf.get_section(table['sh_link'])
    for row in table.iter_relocations():
        yield row, symbols.get_symbol(row['r_info_sym'])


def extract(elf, section, external):
    fields, data = [], {}
    for r, sym in relocations(elf, section):
        name = symbol_name(elf, sym)
        fields.append(dict(offset=r['r_offset'], type=r['r_info_type'], width=4,
                           addend=r['r_addend'], symbol=name))
        if r['r_info_type'] != 2 and 'sampler4MODE' not in name:
            continue
        owner, obj = (elf, sym) if isinstance(sym['st_shndx'], int) else external[name]
        sec = owner.get_section(obj['st_shndx'])
        pos = obj['st_value']
        if sec.name.startswith('.rodata.cst'):
            width = sec['sh_entsize']
            check(width in (8, 16) and sec['sh_flags'] & 16, 'mergeable pool')
            data[name] = dict(pool=sec.data()[pos:pos+width].hex())
            continue
        check(pos == 0 and sec.name.startswith('.data.'), 'data object')
        slots = []
        obj_data = dict(content=sec.data().hex(), slots=slots)
        for row, ptr in relocations(owner, sec):
            check(row['r_info_type'] == 1, 'absolute object reference')
            slots.append(dict(offset=row['r_offset'], symbol=symbol_name(owner, ptr),
                              addend=row['r_addend']))
            if len(sec.data()) == 24:
                path = owner.get_section(ptr['st_shndx'])
                start = ptr['st_value'] + row['r_addend']
                length = struct.unpack_from('<Q', sec.data(), 8)[0]
                obj_data['path'] = path.data()[start:start+length].decode()
        data[name] = obj_data
    table = elf.get_section_by_name('.gcc_except_table' + section.name[5:])
    check(not elf.get_section_by_name('.rela' + table.name), 'LSDA relocation')
    return section.data(), dict(fields=fields, objects=data, lsda=table.data().hex())


def build(harness, target):
    from elftools.elf.elffile import ELFFile
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                    '-q', '--', '-Csave-temps'], cwd=harness, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    result = {}
    with ExitStack() as stack:
        objects = [ELFFile(stack.enter_context(p.open('rb'))) for p in
                   (target / 'release/deps').glob('rpc_read-*.rcgu.o')
                   if '.rpc_read.' in p.name or '.sampler-' in p.name]
        extern = {s.name: (obj, s) for obj in objects for s in obj.get_section_by_name('.symtab').iter_symbols()
                  if s.name and isinstance(s['st_shndx'], int) and s['st_info']['bind'] == 'STB_GLOBAL'}
        for elf in objects:
            for sec in elf.iter_sections():
                for name in READS:
                    if sec.name.startswith(f'.text._ZN8rpc_read{len(name)}{name}17'):
                        check(name not in result, 'duplicate body')
                        result[name] = extract(elf, sec, extern)
    check(result.keys() == READS.keys(), 'missing body')
    return result


def target():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(image) == SHA, 'target digest')
    secs = sections(image)

    def raw(va, length):
        s = next(s for s in secs if s['address'] and s['address'] <= va
                 and va + length <= s['address'] + s['size'])
        i = va - s['address'] + s['offset']
        return image[i:i+length]

    fdes = {f['start']: f for f in eh_frame_records(image, secs)[1] if 0x2a00000 <= f['start'] < 0x2b00000}
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    dyn = {a: b for a, t, b in struct.iter_unpack('<QQq', raw(rd['address'], rd['size'])) if t == 8}
    return raw, fdes, dyn


def validate(name, source, image):
    raw, fdes, dyn = image
    start, end, lsda, callers = READS[name]
    code, meta = source
    body = raw(start, end-start)
    check(fdes[start]['end'] == end and len(code) == end-start, 'FDE extent')
    check(fdes[start]['lsda'] == lsda and raw(lsda, len(bytes.fromhex(meta['lsda']))).hex() == meta['lsda'], 'LSDA')
    for site in callers:
        check(raw(site, 5) == b'\xe8' + struct.pack('<i', start-site-5), 'caller')
    fields = meta['fields']
    stats = compare(code, body, fields)
    check(stats['relocation_qualified'], 'difference outside relocations')
    forward, reverse, mapping, objects = {}, {}, [], {}
    for field in fields:
        off, sym, kind = field['offset'], field['symbol'], field['type']
        check(field['width'] == 4 and code[off:off+4] == bytes(4), 'unlinked field')
        # PC-relative S + A - P. The REPORT state uses A=20 for its +24 member.
        dest = start + off + struct.unpack_from('<i', body, off)[0] - field['addend']
        check(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym, 'bijection')
        check(field['addend'] == -4 or (dest == 0x64f01c0 and field['addend'] == 20), 'addend')
        resolved = dest
        if dest in DATA:
            check(kind == 2 and meta['objects'][sym]['pool'] == raw(dest, DATA[dest]).hex(), 'pool')
        elif dest in GOT or dest in LOOKUP:
            label, resolved = (GOT | LOOKUP)[dest]
            check(kind == 9 and label in sym and dyn[dest] == resolved, 'GOT binding')
        elif dest in DIRECT:
            check(kind == 4 and DIRECT[dest] in sym, 'direct binding')
        else:
            check(kind == 2 and dest in OBJECTS, 'unknown operand')
        if resolved in OBJECTS:
            obj = meta['objects'][sym]
            size = {0x64f01c0: 32, 0x64f06c0: 88}.get(resolved, 24 if 'path' in obj else 40)
            check(obj['content'] == raw(resolved, size).hex(), 'object bytes')
            check([s['offset'] for s in obj['slots']] == OBJECTS[resolved], 'object slots')
            slots = [dyn[resolved+s['offset']] for s in obj['slots']]
            if 'path' in obj:
                check(slots == [0x44e31f] and raw(slots[0], 76) == obj['path'].encode(), 'once.rs')
            elif size == 40:
                check('vtable.shim' in obj['slots'][0]['symbol'] and
                      'call_once_force' in obj['slots'][1]['symbol'], 'once vtable')
            else:
                check('call_once' in obj['slots'][0]['symbol'], 'initializer')
            objects[sym] = list(map(hex, slots))
        mapping.append(dict(offset=off, destination=hex(dest), resolved=hex(resolved)))
    # The slot reader has no error value to free, so it never reaches sdallocx.
    freed = {0x64df4a0} if name == 'storage' else set()
    expected = set(DATA) | set(GOT) - freed | set(DIRECT) - {0x3d48970} | {CALLEE[name]} | (set(OBJECTS) - {0x64f06c0})
    check(set(reverse) == expected, 'destination set')
    check(set(meta['objects']) == set(objects) | {reverse[a] for a in DATA}, 'object set')
    print(f'{name} {start:#x}..{end:#x}: {len(code)} B, {stats["raw_equal_bytes"]} raw equal, '
          f'{len(fields)} fields, {len(reverse)} bindings, 0 non-relocation diffs')
    return dict(name=name, start=start, end=end, callers=list(map(hex, callers)), lsda_va=hex(lsda),
                source_body_sha256=digest(code), target_body_sha256=digest(body),
                raw_equal_bytes=stats['raw_equal_bytes'], raw_difference_offsets=stats['raw_difference_offsets'],
                relocation_qualified=True, relocation_map=mapping, object_targets=objects, compiler=meta)


def measure(sources):
    image = target()
    rows = [validate(n, sources[n], image) for n in READS]
    return (b''.join(sources[n][0] for n in READS),
            dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA, windows=rows))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true', help='rebuild and replace the committed records')
    args = parser.parse_args()
    if args.write:
        with tempfile.TemporaryDirectory() as td:
            body, records = measure(build(HERE / 'harness', Path(td)))
        (HERE / 'bodies.bin').write_bytes(body)
        (HERE / 'records.json').write_text(json.dumps(records, separators=(',', ':')) + '\n')
        return
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    body = (HERE / 'bodies.bin').read_bytes()
    if args.rebuild:
        with tempfile.TemporaryDirectory() as td:
            sources = build(HERE / 'harness', Path(td))
    else:
        sources = {}
        pos = 0
        for row in records['windows']:
            size = row['end'] - row['start']
            sources[row['name']] = body[pos:pos+size], row['compiler']
            pos += size
    check(measure(sources) == (body, records), 'committed evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', SHA)


if __name__ == '__main__':
    main()

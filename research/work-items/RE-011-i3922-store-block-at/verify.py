"""RE-011 #3922. Check the node 115 block-at poll (adapted from store-projections). Only the Rust harness is built."""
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
FILE = 'evm_rpc/src/evm_store.rs'
START, END = 0x2a0bf50, 0x2a0c2ce
CALLS = [0x2a0b3fa, 0x2a0ba32, 0x2a0c37e, 0x2a0c9d6, 0x2a23d76]
TABLE, LOCATION = 0x6012a4, 0x6444ff8
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264,
       0x64df4c0: 0x1680cab, 0x64e1360: 0x1681e80, 0x64e1368: 0x1681e60}


def _strict_object_pairs_218_2334(pairs):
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


def build(harness, target):
    cmd = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '-q',
           '-p', 'mybin', '--bin', 'mybin', '--', '-C', 'save-temps', '--emit=llvm-ir']
    subprocess.run(cmd, cwd=harness, env=dict(os.environ, CARGO_TARGET_DIR=str(target)), check=True)
    return extract(target)


def extract(target):
    from elftools.elf.elffile import ELFFile
    polls = []
    for path in (target / 'release/deps').glob('mybin-*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if section.name.startswith('.text._ZN5mybin12get_block_at28_'):
                    polls.append(read_poll(elf, section))
    [poll] = polls
    return poll


def read_poll(elf, section):
    def references(sec):
        rela = elf.get_section_by_name('.rela' + sec.name)
        symbols = elf.get_section(rela['sh_link'])
        for r in rela.iter_relocations():
            sym = symbols.get_symbol(r['r_info_sym'])
            i = sym['st_shndx']
            ref = elf.get_section(i) if isinstance(i, int) else None
            yield r['r_offset'], r['r_info_type'], r['r_addend'], sym, ref

    fields, names, data = [], [], {}
    for off, kind, add, sym, ref in references(section):
        check(kind in (2, 4, 9) and add == (12 if off == 0x58 else -4), 'unexpected relocation')
        fields.append(dict(offset=off, type=kind, addend=add, width=4))
        names.append(sym.name or ref.name)
        if kind == 2:
            check(sym['st_value'] == 0, 'interior data reference')
            data[ref.name] = ref
    table = data.pop('.rodata' + section.name[5:])
    check(table.data() == bytes(40), 'expected 4 + 6 PC32 entries')
    offsets = []
    for off, kind, add, sym, ref in references(table):
        check(off == 4 * len(offsets) and kind == 2 and ref.name == section.name, 'jump relocation')
        # The selector table starts 16 bytes into the same object section.
        offsets.append(sym['st_value'] + add - (off if off < 16 else off-16))
    check(len(offsets) == 10, 'missing PC32 entry')
    [loc] = data.values()
    [(off, kind, add, sym, ref)] = references(loc)
    check((off, kind) == (0, 1) and len(loc.data()) == 24, 'Location relocation')
    zero, length, line, col = struct.unpack('<QQII', loc.data())
    check(zero == 0, 'Location pointer placeholder')
    pos = sym['st_value'] + add
    file = ref.data()[pos:pos+length].decode()
    check(len(file.encode()) == length, 'Location path length')
    return section.data(), fields, names, offsets, [file, line, col]


def destination(body, start, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


def validate(source):
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(image) == SHA, 'target digest')
    secs = sections(image)

    def raw(va, length):
        s = next(s for s in secs if s['address'] and s['address'] <= va
                 and va + length <= s['address'] + s['size'])
        i = va - s['address'] + s['offset']
        return image[i:i+length]

    fdes = {(f['start'], f['end']) for f in eh_frame_records(image, secs)[1]}
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    dyn = {a: (t, b) for a, t, b in struct.iter_unpack('<QQq', raw(rd['address'], rd['size']))}
    check(all(dyn[k] == (8, v) for k, v in GOT.items()), 'GOT allocator/panic destinations')
    check(dyn[0x64df508] == ((7 << 32) + 6, 0), 'memcpy dynamic symbol')
    forward, reverse = {}, {}
    start, end = START, END
    calls, jt, loc = CALLS, TABLE, LOCATION
    code, fields, names, offsets, location = source
    check((start, end) in fdes and len(code) == end-start, 'get_block_at FDE')
    for at in calls:
        call = raw(at, 5)
        check(call[0] == 0xe8 and destination(call, at, 1) == start, 'caller')
    body = raw(start, len(code))
    stats = compare(code, body, fields)
    check(stats['relocation_qualified'], 'difference outside relocations')
    check(not compare(code, body, [])['relocation_qualified'], 'unmasked negative')
    for i in [0, len(code)//2, len(code)-1]:
        if any(f['offset'] <= i < f['offset']+4 for f in fields):
            continue
        bad = bytearray(code)
        bad[i] ^= 1
        check(not compare(bytes(bad), body, fields)['relocation_qualified'], 'corruption negative')
    mapping = []
    for field, symbol in zip(fields, names, strict=True):
        off = field['offset']
        dest = destination(body, start, off)
        check(field['type'] in (2, 4, 9) and field['width'] == 4 and field['addend'] == (12 if off == 0x58 else -4)
              and code[off:off+4] == bytes(4), 'invalid field')
        base = dest - (field['addend'] + 4)
        check(forward.setdefault(symbol, base) == base and reverse.setdefault(base, symbol) == symbol,
              'not one-to-one')
        mapping.append(dict(offset=off, symbol=symbol, symbol_base=hex(base), target_destination=hex(dest)))
    check(len(fields) == 19 and len(forward) == 11, 'incomplete map')
    for dest, key in [(0x2a191e0, 'fetch_block28'), (0x29e6c90, 'drop_in_place$LT$mybin..fetch_block'),
                      (0x64df508, 'memcpy'), (0x64df480, '_rjem_malloc'), (0x64df498, 'handle_error'),
                      (0x64df4c0, 'panic_in_cleanup'), (0x63f0a50, '_Unwind_Resume'),
                      (0x64e1360, 'resumed_panic'), (0x64e1368, '28panic_const_async_fn_resumed'),
                      (jt, '.rodata.'), (loc, '.data.rel.ro.')]:
        check(key in reverse[dest], 'wrong binding ' + key)
    check([m['target_destination'] for m,f in zip(mapping, fields) if f['type'] == 2] ==
          [hex(jt), hex(jt+16), hex(loc), hex(loc)], 'all PC32 data references')
    expected = [jt + d - start for d in struct.unpack('<4i', raw(jt, 16))]
    expected.extend(jt + 16 + d - start for d in struct.unpack('<6i', raw(jt+16, 24)))
    check(offsets == expected and all(0 <= n < len(code) for n in offsets), 'jump tables')
    kind, ptr = dyn[loc]
    size, ln, column = struct.unpack('<QII', raw(loc+8, 16))
    check(kind == 8 and location == [FILE, 488, 42] == [raw(ptr, size).decode(), ln, column],
          'source location')
    print(f'{start:#x}..{end:#x}: {len(code)} B, {stats["raw_equal_bytes"]} raw equal, '
          f'{len(fields)} fields, 0 non-relocation diffs, {len(forward)} symbol bindings')
    print(f'{location}, PC32 offsets {offsets}, verified callers {[hex(c) for c in calls]}')
    return code, dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA,
                      start=start, end=end, calls=calls, size=len(code),
                      source_body_sha256=digest(code), target_body_sha256=digest(body),
                      raw_equal_bytes=stats['raw_equal_bytes'], raw_difference_offsets=stats['raw_difference_offsets'],
                      relocation_qualified=True, relocations=fields, relocation_map=mapping,
                      jump_tables=offsets, location=location)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    blob = (HERE / 'bodies.bin').read_bytes()
    if args.rebuild:
        with tempfile.TemporaryDirectory() as td:
            source = build(HERE / 'harness', Path(td))
    else:
        source = (blob, records['relocations'], [m['symbol'] for m in records['relocation_map']],
                  records['jump_tables'], records['location'])
    check(validate(source) == (blob, records), 'committed object evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', SHA)


if __name__ == '__main__':
    main()

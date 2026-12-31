"""Offline RE-004 #3913 comparison of the fee trial request and its fourth conversion."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, RATE = 0x36a5540, 0x421e4e0
PARSE, FLOAT, DROP = 0x43099f0, 0x5c44b40, 0x42320d0
SIZES = {START: 904, RATE: 336, PARSE: 502, FLOAT: 669, DROP: 842}
GOT = {0x64e4e60: PARSE, 0x64e4e68: FLOAT, 0x64e6af0: RATE}
NAMES = {PARSE: 'fee_decimal13parse_decimal', FLOAT: 'ToPrimitive$GT$6to_f64',
         DROP: 'drop_in_place$LT$fee_decimal..Error$GT$', RATE: 'fee_decimal4rate'}
SITES = {START: [41, 93, 127, 159, 211, 245, 277, 329, 363, 385], RATE: [29, 73, 110]}
SHARD = ROOT / 'research/byte-windows/fees-a-trial-rates.json'


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dest(data, base, offset):
    return base + offset + 4 + struct.unpack_from('<i', data, offset)[0]


def extract(folder):
    result = {}
    for prefix, va in [('trial_rates', START), ('fee_decimal', RATE)]:
        for path in folder.glob(f'trial_rates.{prefix}*.rcgu.o'):
            with path.open('rb') as f:
                elf = ELFFile(f)
                symbols = elf.get_section_by_name('.symtab')
                for sym in symbols.iter_symbols():
                    if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                        continue
                    if not (sym.name == 'trial_rates' if va == START else NAMES[RATE] in sym.name):
                        continue
                    sec = elf.get_section(sym['st_shndx'])
                    check(va not in result and sym['st_value'] == 0 and
                          sym['st_size'] == sec['sh_size'], 'ambiguous STT_FUNC')
                    reloc = elf.get_section_by_name('.rela' + sec.name)
                    fields = []
                    for r in reloc.iter_relocations():
                        name = symbols.get_symbol(r['r_info_sym']).name
                        target, = [v for v, token in NAMES.items() if token in name]
                        fields.append(dict(offset=r['r_offset'], width=4, type=r['r_info_type'],
                                           addend=r['r_addend'], symbol=NAMES[target]))
                    result[va] = sec.data(), fields
    check(result.keys() == SITES.keys(), 'object missing')
    return result


def verify_link(path, objects):
    """Resolve the independent linker output by symbol, without rebasing it."""
    with path.open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.symtab')
        symbols = {s.name: (s['st_value'], s['st_size']) for s in table.iter_symbols()
                   if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
        text = elf.get_section_by_name('.text')
        code = text.data()
        slots = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                 if t == 8}
    def find(token):
        item, = [v for k, v in symbols.items() if token in k]
        return item
    for va, (body, fields) in objects.items():
        base, size = symbols['trial_rates'] if va == START else find(NAMES[va])
        offset = base - text['sh_addr']
        linked = code[offset:offset+size]
        check(len(linked) == len(body), 'linked size')
        pos = 0
        for field in fields:
            off = field['offset']
            check(linked[pos:off] == body[pos:off], 'linked code')
            dst = dest(linked, base, off)
            if field['type'] == 9:
                dst = slots[dst]
            check(dst == find(field['symbol'])[0], 'linked callee')
            pos = off+4
        check(body[pos:] == linked[pos:], 'linked tail')
    return {name: find(name)[1] for name in NAMES.values()}


def build():
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS='-C save-temps')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                        '-j4'], cwd=HERE, env=env, check=True)
        folder = Path(tmp) / 'release'
        objects = extract(folder / 'deps')
        print('Linked compiler callee sizes', verify_link(folder / 'libtrial_rates.so', objects))
        return objects


def compare(va, compiled, native, fields, slots):
    check(len(native) == len(compiled) == SIZES[va], 'extent')
    check(slots == GOT, 'GOT')
    check([r['offset'] for r in fields] == SITES[va], 'relocation list')
    pos = 0
    bindings = []
    for i, r in enumerate(fields):
        off = r['offset']
        target = RATE if i == 9 else (PARSE, FLOAT, DROP)[i % 3]
        kind = 4 if target == DROP else 9
        check(r == dict(offset=off, width=4, type=kind, addend=-4, symbol=NAMES[target]),
              'compiler relocation')
        check(compiled[pos:off] == native[pos:off], 'instruction difference')
        check(compiled[off:off+4] == bytes(4), 'placed operand')
        direct = dest(native, va, off)
        check(direct == target if kind == 4 else slots.get(direct) == target, 'call destination')
        bindings.append(dict(**r, target_va=hex(direct), callee=hex(target)))
        pos = off + 4
    check(compiled[pos:] == native[pos:], 'tail')
    delta = [i for i, (a, b) in enumerate(zip(compiled, native)) if a != b]
    return dict(start=va, end=va + len(native), body_sha256=digest(compiled),
                target_body_sha256=digest(native), relocations=bindings,
                raw_differences=delta, raw_equal_bytes=len(native)-len(delta),
                non_relocation_diffs=0)


def native_data():
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        check(digest(f.read()) == SHA, 'target hash')
        elf = ELFFile(f)
        def section(name):
            s = elf.get_section_by_name(name)
            return s['sh_addr'], s.data()
        text, code = section('.text')
        ro, data = section('.rodata')
        hdr, index = section('.eh_frame_hdr')
        eh, frame = section('.eh_frame')
        slots = {a: v for a, t, v in struct.iter_unpack('<QQq', section('.rela.dyn')[1])
                 if t == 8 and a in GOT}
    check(index[:4] == bytes([1, 27, 3, 59]), 'header encoding')
    starts = {}
    for i in range(struct.unpack_from('<I', index, 8)[0]):
        a, p = struct.unpack_from('<ii', index, 12+8*i)
        a += hdr
        if a >= 0x5490000 and a not in SIZES:
            continue
        p += hdr-eh
        delta, size = struct.unpack_from('<iI', frame, p+8)
        if a in SIZES or size == SIZES[START]:
            check(a == eh+p+8+delta and a not in starts, 'FDE start')
            starts[a] = size
    check(all(starts.get(a) == n for a, n in SIZES.items()), 'FDE extent')
    def read(a, n):
        base, buf = (text, code) if a >= text else (ro, data)
        check(base <= a and a+n <= base+len(buf), 'section bounds')
        return buf[a-base:a-base+n]
    return read, slots, starts


def constants(read):
    # Solvency's three vector loads and six comparisons against the same floor.
    for site, offset, address in [(0x36a5c24, 3, 0x79d4f0), (0x36a5c33, 3, 0x79d4e0),
                                  (0x36a5c42, 4, 0x79d4d0)]:
        check(dest(read(site, offset+4), site, offset) == address, 'scale xref')
    for site in [0x36a59d0, 0x36a5a1a, 0x36a5a54, 0x36a5a8a, 0x36a5ac4, 0x36a5bbc]:
        check(dest(read(site, 8), site, 4) == 0x459388, 'floor xref')
    scales = [1., .2, 6., .1, 2., 40.]
    check(read(0x79d4d0, 48) == struct.pack('<6d', *scales), 'scale values')
    check(read(0x459388, 8) == struct.pack('<d', 5e-6), 'floor value')
    return {'0x79d4d0': scales, '0x459388': 5e-6}


def analyze(objects):
    read, slots, starts = native_data()
    caller = 0x3c184d6
    call = read(caller, 5)
    check(call[0] == 232 and dest(call, caller, 1) == START, 'start_fee_trial caller')
    # The eagerly constructed conversion error has no payload to free.
    table = 0x7c7828
    entry = table + 4*(0xaf-0x3d)
    check(table + struct.unpack('<i', read(entry, 4))[0] == 0x423228a and
          read(0x423228a, 6) == bytes.fromhex('5b415e415fc3'), 'drop case')
    rows = [compare(a, objects[a][0], read(a, SIZES[a]), objects[a][1], slots)
            for a in (START, RATE)]
    candidates = []
    for a, n in starts.items():
        if n != SIZES[START]:
            continue
        body = read(a, n)
        if all(body[i] == objects[START][0][i] or any(j <= i < j+4 for j in SITES[START])
               for i in range(n)):
            candidates.append(a)
    check(candidates == [START], 'ambiguous lower FDE')
    return dict(task=HERE.name, target_sha256=SHA, caller=hex(caller), lower_candidates=candidates,
                slots={hex(k): hex(v) for k,v in slots.items()}, solvency=constants(read),
                dependencies={hex(a): dict(size=SIZES[a], sha256=digest(read(a, SIZES[a])))
                              for a in (PARSE, FLOAT, DROP)}, helper=rows[1], **rows[0])


def saved(record):
    out = {}
    for a, row, name in [(START, record, 'body.bin'), (RATE, record['helper'], 'rate.bin')]:
        fields = [{k: r[k] for k in ('offset','width','type','addend','symbol')}
                  for r in row['relocations']]
        out[a] = (HERE / name).read_bytes(), fields
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    record = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    objects = saved(record)
    if args.build:
        check(objects == build(), 'live build')
    check(analyze(objects) == record, 'record mismatch')
    window, = json.loads(SHARD.read_text())['windows']
    check(window['start'] == START and window['end'] == START+904 and
          window['source']['body_sha256'] == record['body_sha256'] and
          window['target_body_sha256'] == record['target_body_sha256'], 'shard')
    print(HERE.name, SHA)
    for r in [record, record['helper']]:
        print(hex(r['start']), r['raw_equal_bytes'], '/', r['end']-r['start'],
              'raw equal, all other bytes explained by', len(r['relocations']), 'relocations')
    print('Unique lower caller body. Shared helper excluded. Six scales and floor verified.')


if __name__ == '__main__':
    main()

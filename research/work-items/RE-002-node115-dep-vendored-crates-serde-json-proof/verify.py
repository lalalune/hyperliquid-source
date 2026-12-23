"""Offline, from repo root. Only the probe is built. No executables are run."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import os
import re
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARCH = 'x86_64-unknown-linux-gnu'
OUT = Path('work/sjreal')
CASES = {0x1d985a0: 'Vec$LT$alloc..string..String$GT$',
         0x1d9dd90: 'Vec$LT$$LP$alloc..string..String$C$u64$RP$'}
PEERS = (0x1d97d60, 0x1d9ef90)
ERROR = 'drop_in_place$LT$serde_json..error..ErrorCode$GT$'
GOT = '_rjem_sdallocx'
RESUME = '_Unwind_Resume'


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def packet(name):
    return HERE.parent / ('RE-002-node115-' + name)


def record(name, start):
    records = json.loads((packet(name) / 'linked-comparison.json').read_bytes())['records']
    row, = (r for r in records if r['start'] == start)
    return row


def build():
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
          ARCH, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    print('lock', digest((HERE / 'Cargo.lock').read_bytes()))
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                    '-j2', '--target', ARCH, '--target-dir', OUT, '--manifest-path',
                    HERE / 'Cargo.toml'], env=dict(os.environ, RUSTFLAGS='-C save-temps'),
                   check=True)
    obj, = (OUT / ARCH / 'release/deps').glob('json_cleanup_probe-*.json_cleanup_probe.*rcgu.o')
    return ELFFile(BytesIO(obj.read_bytes()))


def provenance(image):
    inventory = json.loads((packet('vendor-inventory') / 'inventory.json').read_bytes())
    build = json.loads((HERE.parent / 'RE-002-build-provenance/provenance-115.json').read_bytes())
    check(digest(image) == TARGET == inventory['target']['sha256'] == build['sha256'], 'target')
    item, = (r for r in inventory['vendored'] if r['directory'] == 'serde_json')
    fact, = (r for r in build['facts'] if r['key'] == 'crate.z_vendor_dir'
             and r['value']['dir'] == 'serde_json')
    paths = [(hex(m.start()), m[1].decode()) for m in
             re.finditer(rb'z_vendor/serde_json/(src/[a-z/]+\.rs)', image)]
    check(sorted(path for _, path in paths) == item['source_files'] and
          paths[0][0] == fact['evidence']['file_offset'] and
          len(paths) == fact['evidence']['occurrences'] and
          item['version_in_path'] is fact['value']['version_in_path'] is None, 'inventory')
    print('node115', TARGET, paths)


def role(symbol):
    return 'ErrorCode' if ERROR in symbol else symbol


def frame(image, index, start, size):
    # This family uses a zPLR CIE, signed PC-relative 32-bit pointers.
    fde, cie, lsda = index[start]
    check(image[cie+8:cie+15] == b'\x01zPLR\0\x01' and
          image[cie+23:cie+25] == b'\x1b\x1b', 'CIE')
    length, back, delta, span, aug, offset = struct.unpack_from('<IIiIBi', image, fde)
    check(fde+4-back == cie and fde+8+delta == start and span == size and
          length >= 17 and aug == 4 and fde+17+offset == lsda, 'FDE')
    return lsda


def peer(image, index, rows, start):
    name = 'json-error-layouts-link'
    r = record(name, start)
    data = (packet(name) / 'linked-code.bin').read_bytes()
    body = data[r['offset']:r['offset']+r['length']]
    frame(image, index, start, len(body))
    check(start not in CASES and rows[start]['raw_equal'] and
          digest(body) == r['sha256'] == rows[start]['target_body_sha256'] and
          body == code(image, start, len(body)), 'peer body')
    addresses = {}
    for pos, kind, add, sym in r['fields']:
        key = role(sym)
        check(add == -4 and kind == (9 if key == GOT else 4), 'peer RELA')
        value = start + pos - add + struct.unpack_from('<i', body, pos)[0]
        check(addresses.setdefault(key, value) == value, 'peer conflict')
    print('peer', hex(start), digest(body), {k: hex(v) for k, v in addresses.items()})
    return addresses


def code(image, va, size):
    return image[va-0x1000:va-0x1000+size]


def fields(obj, section):
    syms = obj.get_section_by_name('.symtab')
    result = []
    for rel in obj.get_section_by_name('.rela' + section.name).iter_relocations():
        sym = syms.get_symbol(rel['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        result.append((rel['r_offset'], rel['r_info_type'], rel['r_addend'], name))
    return result


def place(data, relas, start, addresses):
    result = bytearray(data)
    for pos, kind, add, symbol in relas:
        key = role(symbol)
        check(kind == (9 if key == GOT else 4) and add == -4 and
              result[pos:pos+4] == bytes(4), 'invalid relocation or corrupt placeholder')
        struct.pack_into('<i', result, pos, addresses[key]+add-start-pos)
    return bytes(result)


def differences(a, b):
    check(len(a) == len(b), 'extent')
    return [i for i, pair in enumerate(zip(a, b)) if pair[0] != pair[1]]


def cfg(body, start, addresses, table):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, start))
    boundaries = {i.address for i in ins}
    check(sum(i.size for i in ins) == len(body), 'decode')
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            check(i.operands[0].imm in boundaries, 'branch')
    calls = [i for i in ins if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM]
    check([i.operands[0].imm for i in calls] == [addresses['ErrorCode'], addresses[RESUME]],
          'direct calls')
    # Two ULEB128 call-site records, no type table. First covers the drop.
    pad = len(body)-27
    check(table == bytes([255,255,1,10,24,8,pad,1,0,32,len(body)-32,1,0,0,0,0])
          and start+pad in boundaries and calls[0].address-start == 27 and
          calls[1] == ins[-1], 'cleanup landing pad')
    print('cfg', len(ins), 'instructions, cleanup', hex(start+pad), 'LSDA', table.hex())


def run():
    image = Path('artifacts/node/115/hl-node').read_bytes()
    provenance(image)
    obj = build()
    rows = {r['start']: r for r in json.loads(Path('research/catalogue/byte-coverage.json')
                                             .read_bytes())['windows']}
    index = {}
    with open('work/index/node-115-fde.tsv') as stream:
        next(stream)
        for line in stream:
            parts = line.split('\t')
            if parts[6]:
                index[int(parts[0], 16)] = tuple(int(x, 16) for x in parts[4:7])
    addresses, other = [peer(image, index, rows, a) for a in PEERS]
    check(addresses == other, 'peer disagreement')
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name('.text')
    check(text['sh_addr']-text['sh_offset'] == 4096, 'text mapping')
    dyn = elf.get_section_by_name('.rela.dyn').data()
    slot, = (a for p, k, a in struct.iter_unpack('<QQq', dyn) if p == addresses[GOT] and k == 8)
    helper = addresses['ErrorCode']
    for va, size, token in [(slot, 165, GOT), (helper, 242, ERROR)]:
        row = rows[va]
        check(row['raw_equal'] and token in row['label'] and row['bytes'] == size and
              digest(code(image, va, size)) == row['target_body_sha256'], 'helper')
        print('exact outside witness', hex(va), token, size, row['target_body_sha256'])
    frame(image, index, helper, 242)
    witness = packet('wave20-alloc-panic-link')
    records = json.loads((witness / 'linked-comparison.json').read_bytes())['records']
    match, = (r for r in records if r['id'] == rows[helper]['id'])
    saved = (witness / 'linked-code.bin').read_bytes()[match['offset']:][:match['length']]
    check(saved == code(image, helper, 242) and ERROR in match['source_symbol'], 'outside drop')
    print('outside drop RELA', match['fields'])
    sections = [s for s in obj.iter_sections() if s.name.startswith('.text.')]
    local, = (s for s in sections if ERROR in s.name)
    print('different local helper', local.name, len(local.data()), local.data().hex(), fields(obj, local))
    for start, key in CASES.items():
        section, = (s for s in sections if key in s.name and 'Result$LT$' in s.name)
        data = section.data()
        relas = fields(obj, section)
        check(relas[0][3] == local.name and len(relas) == 5, 'helper symbol')
        linked = place(data, relas, start, addresses)
        lsda = frame(image, index, start, len(data))
        table = obj.get_section_by_name('.gcc_except_table' + section.name[5:]).data()
        check(image[lsda:lsda+len(table)] == table, 'LSDA mismatch')
        cfg(linked, start, addresses, table)
        target = code(image, start, len(data))
        row = rows[start]
        previous = record('thinlto-external-slots-link', start)
        partial = (packet('thinlto-external-slots-link') / 'linked-code.bin').read_bytes()
        partial = partial[previous['source_offset']:][:len(data)]
        prior = record('json-result-thinlto-link', start)
        check(digest(data) == prior['source_sha256'] and digest(partial) == previous['source_body_sha256']
              and differences(partial, target) == row['raw_difference_offsets']
              and row['target_body_sha256'] == digest(target) == prior['sha256']
              and linked == target, 'caller comparison')
        print(row['id'], hex(start), section.name, 'raw', data.hex(), 'RELA', relas)
        print('unlinked differences', differences(data, target), 'registered differences',
              differences(partial, target), 'linked', len(data), digest(linked), linked.hex())
        wrong, = (s for s in sections if 'Result$LT$alloc..vec..Vec' in s.name
                  and s != section and s.data() != data and len(s.data()) == len(data))
        bad = place(wrong.data(), fields(obj, wrong), start, addresses)
        control = differences(bad, target)
        check(control == [83, 118] and bad[83] == 2 * linked[83] and
              bad[118] == linked[118] + 1, 'stride control')
        print('stride and shift', [(i, linked[i], bad[i]) for i in control])
        print('wrong stride', wrong.name, control, wrong.data().hex(), fields(obj, wrong))
        damaged = bytearray(data)
        damaged[relas[0][0]] ^= 1
        try:
            place(damaged, relas, start, addresses)
        except ValueError as exc:
            print('corrupt compiler input rejected:', exc)
        else:
            raise ValueError('accepted corrupt relocation')


if __name__ == '__main__':
    run()

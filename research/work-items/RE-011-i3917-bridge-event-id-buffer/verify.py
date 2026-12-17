"""Rebuild one bridge event key writer, without placing any object operands."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, TABLE = 0x291f850, 0x291fca2, 0x5fd560
WINDOW = 'node115-i3917-bridge-event-id-buffer-291f850'
CALLERS = {0x227d090: 0x227d36a, 0x290ce10: 0x290cfd8, 0x291bde0: 0x291bffd}
# Source symbol, target entry, independent registry label fragment, dependency class.
CALLS = {
    'write_uint': (0x25e9f10, 'write_uint', 'vendored-crates'),
    'write_str': (0x25e8bf0, 'write_str', 'vendored-crates'),
    'write_hex': (0x2631270, 'serialize_raw', 'vendored-crates'),
    'do_reserve_and_handle': (0x231e050, 'do_reserve_and_handle', 'rust-alloc'),
}
LITERALS = {
    'Deposit': 0x5fe8fe, 'InvalidatedWithdrawal': 0x5fe905,
    'RequestedWithdrawal': 0x5fe91a, 'FinalizedWithdrawal': 0x5fe92d,
    'FinalizedValidatorSetUpdate': 0x5fe940, 'RequestedValidatorSetUpdateEvent': 0x4584c0,
    'i': 0x5fe81e, 'h': 0x5fe990,
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def extract(elf, section):
    body = section.data()
    table = '.rodata.' + section.name.removeprefix('.text.')
    fields = []
    for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
        sym = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        kind, off = r['r_info_type'], r['r_offset']
        require(r['r_addend'] == -4 and body[off:off+4] == bytes(4), 'nonblank operand')
        if kind == 4:
            name, = [name for name in CALLS if name in sym.name]
            addr = CALLS[name][0]
        else:
            require(kind == 2, 'unexpected relocation type')
            data = elf.get_section(sym['st_shndx'])
            require(data.name.startswith('.rodata'), 'not rodata')
            if data.name == table:
                require(sym['st_value'] == 0, 'table offset')
                name, addr = 'event dispatch', TABLE
            else:
                i = sym['st_value']
                n = sym['st_size'] or data.data_size
                name = data.data()[i:i+n].decode('ascii')
                addr = LITERALS[name]
        fields.append(dict(offset=off, type=kind, width=4, addend=-4,
                           symbol=name, destination=hex(addr)))
    require(elf.get_section_by_name(table).data() == bytes(24), 'unlinked table')
    arms = []
    for r in elf.get_section_by_name('.rela' + table).iter_relocations():
        sym = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        require(r['r_info_type'] == 2 and elf.get_section(sym['st_shndx']).name == section.name
                and r['r_offset'] == len(arms)*4, 'table relocation')
        arms.append(START + sym['st_value'] + r['r_addend'] - r['r_offset'])
    require(len(arms) == 6 and len(fields) == 28, 'incomplete RELA coverage')
    return body, fields, arms


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
               '--bin', 'event_id_main', '--', '-C', 'save-temps']
        print(' '.join(cmd), flush=True)
        subprocess.run(cmd, cwd=HERE, check=True, env=dict(os.environ, CARGO_TARGET_DIR=tmp,
                       RUSTFLAGS='-C symbol-mangling-version=v0'))
        found = []
        for obj in Path(tmp).glob('release/deps/event_id_main-*.event_id_main.*.rcgu.o'):
            with obj.open('rb') as f:
                elf = ELFFile(f)
                for s in elf.iter_sections():
                    if (s.name.startswith('.text.') and '10EthEventId' in s.name
                            and '9serialize' in s.name and '10SerializerI' in s.name
                            and '3vec3Vec' in s.name):
                        found.append(extract(elf, s))
        result, = found
        return result


def compare(body, fields, arms, target, table):
    require(len(body) == len(target) == END-START, 'FDE extent')
    decoded = {a: (size, op) for a, size, op, _ in MD.disasm_lite(target, START)}
    require(sum(s for s, _ in decoded.values()) == len(body), 'decode')
    mask = set()
    for f in fields:
        i = f['offset']
        insn = START+i-(1 if f['type'] == 4 else 3)
        require(decoded.get(insn) == ((5, 'call') if f['type'] == 4 else (7, 'lea')),
                'operand boundary')
        addr = START+i+4+struct.unpack_from('<i', target, i)[0]
        require(hex(addr) == f['destination'], 'wrong destination at ' + hex(insn))
        mask.update(range(i, i+4))
    require(len(mask) == 112, 'overlapping fields')
    require(all(body[i] == b for i, b in enumerate(target) if i not in mask), 'ordinary byte')
    for index, arm in enumerate(arms):
        require(arm == TABLE+struct.unpack_from('<i', table, 4*index)[0]
                and decoded.get(arm) == (7, 'lea'), 'dispatch target')
        name = list(LITERALS)[index]
        require(any(f['offset'] == arm-START+3 and f['symbol'] == name for f in fields),
                'event order')


def check_sites(text, fdes):
    for start, site in CALLERS.items():
        code = text[start:fdes[start]]
        decoded = {a: (size, op, args) for a, size, op, args in MD.disasm_lite(code, start)}
        require(decoded.get(site) == (5, 'call', hex(START)), 'caller ' + hex(site))


def main(write):
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == DIGEST, 'target')
    print(HERE.name, DIGEST, flush=True)
    _, ranges, _ = fde_extents(image)
    fdes = {r['start']: r['end'] for r in ranges if r['section'] == '.text'}
    require(fdes[START] == END, 'boundary')
    # #115 .text VAs exceed file offsets by 0x1000. .rodata is identity mapped.
    text = bytes(4096) + image[:END-4096]
    check_sites(text, fdes)
    target = text[START:END]
    table = image[TABLE:TABLE+24]
    for name, addr in LITERALS.items():
        require(0x430400 <= addr < 0xb9ea40 and image[addr:addr+len(name)] == name.encode(),
                'literal ' + name)
    wins = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    overlaps = [w for w in wins if w['start'] < END and START < w['end']]
    require((write and not overlaps) or (len(overlaps) == 1 and overlaps[0]['id'] == WINDOW),
            'overlap or missing registration')
    if overlaps:
        row, = overlaps
        require((row['start'], row['end'], row['component']) == (START, END, 'bridge')
                and row['source']['path'] == str(HERE.relative_to(ROOT) / 'event.o.bin')
                and row['source']['body_sha256'] == sha((HERE / 'event.o.bin').read_bytes())
                and row['target_body_sha256'] == sha(target)
                and row['relocations'] == dict(path=str(HERE.relative_to(ROOT) / 'records.json'),
                                               pointer=['relocations']), 'registry binding')
    for addr, label, dep in CALLS.values():
        w, = [w for w in wins if w['start'] == addr]
        require(w['end'] == fdes[addr] and w.get('dependency') == dep and label in w['label']
                and sha(text[addr:w['end']]) == w['target_body_sha256'], 'callee ' + label)
    compiler = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(compiler.startswith('rustc 1.95.0 '), 'toolchain')
    (ROOT / 'work').mkdir(exist_ok=True)
    body, fields, arms = build()
    require((body, fields, arms) == build(), 'clean rebuild')
    compare(body, fields, arms, target, table)
    controls = 0

    def reject(fn, *args):
        nonlocal controls
        try:
            fn(*args)
        except ValueError:
            controls += 1
        else:
            raise RuntimeError('accepted corrupt input')

    reject(compare, bytes([body[0]^1])+body[1:], fields, arms, target, table)
    for f in fields:
        changed = bytearray(target)
        off = f['offset']
        # A different valid FDE, equal-length literal where available, or shifted table.
        other = {0x25e9f10: 0x25e8bf0, TABLE: TABLE+4, 0x5fe91a: 0x5fe92d,
                 0x5fe81e: 0x5fe990}.get(int(f['destination'], 16),
                                          0x25e9f10 if f['type'] == 4 else 0x5fe91a)
        struct.pack_into('<i', changed, off, other - START-off-4)
        reject(compare, body, fields, arms, changed, table)
    for i in range(6):
        altered = bytearray(table)
        j = (i+1) % 6
        altered[4*i:4*i+4] = table[4*j:4*j+4]
        reject(compare, body, fields, arms, target, altered)
    for site in CALLERS.values():
        altered = bytearray(text)
        altered[site+1] ^= 1
        reject(check_sites, altered, fdes)
    record = dict(sha256=DIGEST, rustc=compiler, start=hex(START), end=hex(END),
                  callers={hex(a): hex(b) for a, b in CALLERS.items()},
                  target_sha256=sha(target), object_sha256=sha(body),
                  raw_differences=[i for i, b in enumerate(body) if b != target[i]],
                  non_relocation_differences=0, relocations=fields,
                  dispatch=hex(TABLE), arms=list(map(hex, arms)), rejected=controls)
    outputs = {'event.o.bin': body, 'records.json': (json.dumps(record, indent=2)+'\n').encode()}
    for name, data in outputs.items():
        if write:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
    print(compiler, 'two clean builds, object', sha(body))
    print(len(overlaps), 'prior windows;', len(body), 'bytes;', len(record['raw_differences']),
          'raw differences; 0 outside RELA; 28 bindings; 6 arms; 3 callers;', controls, 'controls rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)

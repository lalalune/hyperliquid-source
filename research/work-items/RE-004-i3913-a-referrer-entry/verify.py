"""Static comparison of node #115's borrowed referrer-entry MessagePack writer."""
import argparse
from hashlib import sha256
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
START = 0x2739c90
SIZE = 806
LITERALS = {'cumVlm': 0x5f60e1, 'cumRewardedFeesSinceReferred': 0x5f60e7,
            'cumFeesRewardedToReferrer': 0x5f6103, 'timeJoined': 0x5f611c,
            'user': 0x459fa4, 'Address': 0x5ed201}
DIRECT = {'write_map_len': 0x25e7670, 'write_array_len': 0x25e7940,
          'write_str': 0x25e8750, 'write_uint': 0x25e9c70,
          'serialize_newtype_struct': 0x2277b70, 'token_map': 0x2830320,
          '_Unwind_Resume': 0x63f0a50}
GOT = {'quantity_text': 0x64e5bd8, '_rjem_sdallocx': 0x64df4a0}
SLOTS = {0x64e5bd8: 0x44a61d0, 0x64df4a0: 0x635de30}
REFS = {**DIRECT, **GOT, **LITERALS}


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def hash_bytes(data):
    return sha256(data).hexdigest()


def compile_body(folder):
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '-j', '4'], cwd=HERE, env=env, check=True)
    return extract(folder / 'release/deps')


def extract(folder):
    files = sorted(folder.glob('fees_referrer.fees_referrer*.rcgu.o'))
    names = {}
    lengths = {}
    expected_sizes = {'write_map_len': 299, 'write_array_len': 299,
                      'write_str': 404, 'write_uint': 738,
                      'serialize_newtype_struct': 1452,
                      'token_map': 300, 'quantity_text': 283}
    bodies = []
    for path in files:
        with path.open('rb') as f:
            elf = ELFFile(f)
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    lengths[sym.name] = sym['st_size']
                if sym['st_info']['type'] == 'STT_OBJECT' and sym['st_size'] in (4, 6, 7, 10, 25, 28):
                    section = elf.get_section(sym['st_shndx'])
                    offset = sym['st_value']
                    names[sym.name] = section.data()[offset:offset + sym['st_size']]
            section = elf.get_section_by_name('.text.write_ref')
            if section is None:
                continue
            func, = table.get_symbol_by_name('write_ref')
            check(func['st_info']['type'] == 'STT_FUNC' and func['st_size'] == SIZE
                  and not func['st_value'], 'STT_FUNC extent')
            refs = []
            for rel in elf.get_section_by_name('.rela.text.write_ref').iter_relocations():
                sym = table.get_symbol(rel['r_info_sym'])
                label = sym.name
                if sym['st_info']['type'] == 'STT_SECTION':
                    section_ref = elf.get_section(sym['st_shndx'])
                    label = section_ref.name
                    if label.startswith('.rodata'):
                        names[label] = section_ref.data()
                refs.append((rel['r_offset'], rel['r_info_type'], rel['r_addend'], label))
            bodies.append((section.data(), refs))
    (body, refs), = bodies
    fields = []
    for offset, kind, addend, symbol in refs:
        if kind == 2:
            key = names[symbol].decode('ascii')
            check(key in LITERALS, 'unexpected compiler literal')
        else:
            key, = [k for k in (GOT if kind == 9 else DIRECT) if k in symbol]
            if key in expected_sizes:
                check(lengths[symbol.removeprefix('.text.')] == expected_sizes[key],
                      'recheck callee discrepancy')
        fields.append(dict(offset=offset, width=4, type=kind, addend=addend,
                           name=key, target_va=hex(REFS[key])))
    return body, fields


def compare(body, target, fields):
    check(len(body) == len(target) == SIZE and len(fields) == 27, 'extent or field count')
    check(set(r['name'] for r in fields) == set(REFS), 'incomplete references')
    cursor = 0
    for r in fields:
        i, key = r['offset'], r['name']
        check(cursor <= i <= SIZE - 4 and r['width'] == 4 and r['addend'] == -4, 'bad field')
        check(r['type'] == (2 if key in LITERALS else 9 if key in GOT else 4), 'relocation type')
        check(body[cursor:i] == target[cursor:i] and body[i:i+4] == bytes(4), 'non-relocation or placement')
        addr = START + i + 4 + struct.unpack_from('<i', target, i)[0]
        check(addr == REFS[key] and hex(addr) == r['target_va'], 'wrong referent')
        cursor = i + 4
    check(body[cursor:] == target[cursor:], 'tail')


def inspect(body, fields):
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        check(hash_bytes(f.read()) == SHA, 'wrong node')
        elf = ELFFile(f)
        def read(name, va, n):
            section = elf.get_section_by_name(name)
            off = va - section['sh_addr']
            check(0 <= off <= section['sh_size'] - n, 'section')
            f.seek(section['sh_offset'] + off)
            return f.read(n)
        target = read('.text', START, SIZE)
        compare(body, target, fields)
        for key, va in LITERALS.items():
            check(read('.rodata', va, len(key)) == key.encode(), 'literal')
        for va, data in [(0x459898, bytes.fromhex('c5200000700a0000')),
                         (0x5f6126, b'tokenToState')]:
            check(read('.rodata', va, len(data)) == data, 'helper data')
        relative = {a: dest for a, info, dest in struct.iter_unpack(
            '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8 and a in SLOTS}
        check(relative == SLOTS, 'dynamic slots')
        plt = read('.plt', DIRECT['_Unwind_Resume'], 6)
        check(plt[:2] == b'\xff\x25' and DIRECT['_Unwind_Resume'] + 6
              + struct.unpack_from('<i', plt, 2)[0] == 0x64ee178, 'unwind PLT')
        jump, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                 if r['r_offset'] == 0x64ee178]
        check(jump['r_info_type'] == 7 and elf.get_section_by_name('.dynsym').get_symbol(
              jump['r_info_sym']).name == '_Unwind_Resume', 'unwind import')
        hdr = elf.get_section_by_name('.eh_frame_hdr')
        frame = elf.get_section_by_name('.eh_frame')
        idx, raw = hdr.data(), frame.data()
        check(idx[:4] == bytes([1, 27, 3, 59]), 'FDE header')
        sizes = {}
        for i in range(12, 12 + 8 * struct.unpack_from('<I', idx, 8)[0], 8):
            start, ptr = struct.unpack_from('<ii', idx, i)
            start += hdr['sh_addr']
            if start >= 0x5490000 and start not in SLOTS.values():
                continue
            ptr += hdr['sh_addr'] - frame['sh_addr']
            delta, n = struct.unpack_from('<iI', raw, ptr+8)
            if n == SIZE or start == START or start in DIRECT.values() or start in SLOTS.values():
                check(ptr + frame['sh_addr'] + 8 + delta == start, 'FDE PC')
                sizes[start] = n
        check(sizes[START] == SIZE, 'target extent')
        mask = {i for r in fields for i in range(r['offset'],r['offset']+4)}
        twins = []
        for start, n in sizes.items():
            if n == SIZE and start < 0x5490000:
                candidate = read('.text', start, SIZE)
                if all(c == body[i] or i in mask for i,c in enumerate(candidate)):
                    twins.append(start)
        check(twins == [START], 'unexpected lower twin')
        callees = {}
        for name, addr in {**DIRECT, **GOT}.items():
            if name == '_Unwind_Resume':
                continue
            dest = SLOTS.get(addr, addr)
            callees[name] = dict(va=hex(dest), size=sizes[dest],
                                sha256=hash_bytes(read('.text', dest, sizes[dest])))
    return dict(packet=HERE.name, credited=False, target_sha256=SHA, start=START, end=START+SIZE,
                body_sha256=hash_bytes(body), target_body_sha256=hash_bytes(target),
                raw_equal_bytes=sum(a == b for a,b in zip(body,target)),
                raw_differences=[i for i in range(SIZE) if body[i] != target[i]],
                non_relocation_diffs=0, relocations=fields, target_callees=callees,
                lower_fde_candidates=twins)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    rec = json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    body = (HERE/'caller.bin').read_bytes()
    check(inspect(body, rec['relocations']) == rec, 'stored comparison')
    if args.build:
        (ROOT/'work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            check(compile_body(Path(tmp)) == (body,rec['relocations']), 'rebuild')
    print(HERE.name, SHA)
    print('0x2739c90..0x2739fb6', rec['raw_equal_bytes'], '/ 806 raw equal, 27 bound fields')


if __name__ == '__main__':
    main()

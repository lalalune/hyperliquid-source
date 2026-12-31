"""RE-008. Compare the two destination/usd payloads reached by vote-state writers."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require, summarize
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-consensus-vote-payment-'
CASES = [
    (0x5afe850, 335, 'buffered', 0x536a470, 0x536a58f),
    (0x5afe9a0, 548, 'vector', 0x536a740, 0x536a85c),
]
LITERALS = {'Address': 0x935ee7, 'destination': 0x93eb06, 'usd': 0x93eafc}
CALLS = {
    'write_map_len': 0x57ce100,
    'write_array_len': 0x57ceba0,
    'write_str': 0x57cf860,
    'do_reserve_and_handle': 0x5963a10,
    'write_uint': (0x57d00b0, 0x57cfd20),
    'serialize_newtype_struct': (0x52f7bf0, 0x52f15d0),
}


def symbols(base, joint=False):
    deps = base / 'out/x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('consensus_rmp_batch31-*.consensus*.rcgu.o')):
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                continue
            stream.seek(0)
            obj = ELFFile(stream)
            require(obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64', path)
            table = obj.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                names = ('UserUsd', 'UniqueKeyState') if joint else ('VotePayment',)
                if joint and sym['st_size'] not in (710, 1014, 335, 548):
                    continue
                if sym['st_info']['type'] != 'STT_FUNC' or not any(n in sym.name for n in names):
                    continue
                if sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                sec = obj.get_section(sym['st_shndx'])
                body = sec.data()
                require(sym['st_value'] == 0 and len(body) == sym['st_size'], sym.name)
                rel = obj.get_section_by_name('.rela' + sec.name)
                require(rel['sh_info'] == sym['st_shndx'], sec.name)
                fields = []
                for entry in rel.iter_relocations():
                    symbol = table.get_symbol(entry['r_info_sym'])
                    field = dict(offset=entry['r_offset'], kind=entry['r_info_type'],
                                 width=4, addend=entry['r_addend'], symbol=symbol.name)
                    if field['kind'] == 2 and not joint:
                        data = obj.get_section(symbol['st_shndx']).data()
                        require(symbol['st_value'] == 0, symbol.name)
                        field['literal'] = data.decode()
                    fields.append(field)
                yield sym.name, body, fields


def resolve(field, vector, raw, fdes):
    require(field['addend'] == -4, field)
    if field['kind'] == 2:
        name = field['literal']
        dst = LITERALS[name]
        require(raw[dst:dst+len(name)] == name.encode(), name)
        return dst
    require(field['kind'] == 4, field)
    key, = [name for name in CALLS if name in field['symbol']]
    dst = CALLS[key]
    if isinstance(dst, tuple):
        dst = dst[vector]
    require(dst in fdes, hex(dst))
    return dst


def predict(body, fields, va, vector, raw, fdes):
    linked = bytearray(body)
    for r in fields:
        i = r['offset']
        require(body[i:i+4] == bytes(4), i)
        if r['kind'] == 4:
            require(body[i-1] == 0xe8, i)
        dst = resolve(r, vector, raw, fdes)
        r['destination'] = hex(dst)
        struct.pack_into('<i', linked, i, dst - va - i - 4)
    return linked


def check_helpers(raw, fdes):
    # Cross-check the placement table with existing #115 windows. Keep the
    # two external newtype helpers separate from the raw-equal dependencies.
    wanted = {addr for target in CALLS.values()
              for addr in (target if isinstance(target, tuple) else [target])}
    for shard in ['dep-vendored-crates-01', 'dep-vendored-crates-05',
                  'dep-rust-alloc-01', 'fp-action-wire']:
        path = ROOT / f'research/byte-windows/{shard}.json'
        for row in json.loads(path.read_bytes())['windows']:
            a, b = row['start'], row['end']
            if a not in wanted:
                continue
            require(fdes[a] == b and row['target'] == 'node115', row['id'])
            original = raw[a-4096:b-4096]
            require(digest(original) == row['target_body_sha256'], row['id'])
            src = row['source']
            pos = src['offset']
            body = (ROOT / src['path']).read_bytes()[pos:pos+b-a]
            require(digest(body) == src['body_sha256'], src)
            if a in CALLS['serialize_newtype_struct']:
                # Same non-relocation bytes. Distinguish the externally
                # registered copies by their respective write_str destinations.
                field = 109
                call = a + field + 4 + struct.unpack_from('<i', original, field)[0]
                require(original[field-1] == 0xe8 and
                        call == (0x57cf860 if a == 0x52f7bf0 else 0x57cf5d0), row['id'])
                print('newtype call edge', row['id'], hex(call))
            else:
                require(body == original, row['id'])
                print('raw-equal registered helper', row['id'])
            wanted.remove(a)
    require(not wanted, wanted)


def analyze(base, control):
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'wrong capture')
    print('RE-008 #3926 Linux x86-64 #115', SHA)
    fdes = {r['start']: r['end'] for r in eh_frame_records(raw)[1]}
    check_helpers(raw, fdes)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    funcs = sorted(symbols(base), key=lambda item: len(item[1]))
    require(len(funcs) == len(CASES), 'expected two serializer symbols in a clean build')
    bodies = bytearray()
    records = []
    for vector, ((va, size, label, caller, site), (sym, body, fields)) in enumerate(zip(CASES, funcs)):
        require(fdes[va] == va+size, hex(va))
        target = raw[va-4096:va-4096+size]
        insns = md.disasm(raw[caller-4096:fdes[caller]-4096], caller)
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == hex(va)
                    for i in insns), hex(site))
        print(hex(va), label, 'build/target', len(body), size, digest(body), digest(target))
        if control:
            require(len(body) == (306, 563)[vector] != size, label)
            continue
        result = compare(body, target, fields)
        require(result['relocation_qualified'], result)
        linked = predict(body, fields, va, vector, raw, fdes)
        require(linked == target, 'linked bytes differ')
        # Swapping the two otherwise similar writer variants must fail.
        swapped = predict(body, [r.copy() for r in fields], va, 1-vector, raw, fdes)
        require(swapped != target, 'wrong writer accepted')
        for i in range(size):
            linked[i] ^= 1
            require(linked != target, i)
            linked[i] ^= 1
        require(linked[:-1] != target, 'truncation')
        for r in fields:
            print(' ', r['offset'], r['kind'], r.get('literal', r['symbol']), r['destination'])
        records.append(dict(start=va, end=va+size, label=label, caller=hex(caller),
                            site=hex(site), symbol=sym, source_offset=len(bodies),
                            target_body_sha256=digest(target), source_body_sha256=digest(body),
                            relocations=fields, comparison=result))
        bodies.extend(body)
    if control:
        print('Unmodified rmp-serde rejected on both extents')
        return
    totals = summarize([r['comparison'] for r in records])
    print(totals)
    print('Both placement checks passed. Rejected swapped writers, one-bit flip per byte and truncation.')
    return bytes(bodies), dict(target_sha256=SHA, records=records, summary=totals)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    windows = []
    for i, row in enumerate(records):
        a, b = row['start'], row['end']
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', component='consensus', target='node115',
            label=f"Vote-state destination/usd payload RMP {row['label']} ({a:#x})",
            start=a, end=b, target_body_sha256=row['target_body_sha256'],
            source=dict(path=path, encoding='binary', offset=row['source_offset'],
                        length=b-a, body_sha256=row['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO derive(Serialize), rmp-serde newtype kept out of line',
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC',
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('base', type=Path)
    parser.add_argument('--control', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    result = analyze(args.base, args.control)
    if result:
        bodies, doc = result
        for name, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
            print(name, digest(data))
            if args.record:
                (HERE / name).write_bytes(data)
            else:
                require((HERE / name).read_bytes() == data, name)

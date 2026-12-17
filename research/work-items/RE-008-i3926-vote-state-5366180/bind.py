"""RE-008: check vote-state PLT32 fields against registered linked helpers."""
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
PACKET = ROOT / 'research/work-items/RE-008-i3926-vote-state-5366180'
sys.path.insert(0, str(PACKET))
from census import SHA, check, sha, compare, eh_frame_records

# These IDs refer to already linked dependency implementations. Use the
# compiler symbol and writer kind to predict the destination before reading
# any measured displacement.
WRITERS = {
    'write_map_len': 'node115-rmp-encode-57ce100',
    'write_array_len': 'node115-rmp-encode-57ceba0',
    'buffered write_str': 'node115-rmp-encode-57cf860',
    'vector write_str': 'node115-w20-rmp-serde-a-57cf5d0',
    'do_reserve_and_handle': 'node115-coll-w12-5963a10',
}


def helpers(raw):
    fdes = {r['start']: r['end'] for r in eh_frame_records(raw)[1]}
    seen = {}
    for shard in ('rust-alloc-01', 'vendored-crates-05', 'vendored-crates-06'):
        path = ROOT / f'research/byte-windows/dep-{shard}.json'
        for w in json.loads(path.read_text())['windows']:
            if w['id'] not in WRITERS.values():
                continue
            a, b = w['start'], w['end']
            check(w['target'] == 'node115' and fdes[a] == b, w['id'])
            src = w['source']
            off = src['offset']
            compiled = (ROOT / src['path']).read_bytes()[off:off+b-a]
            check(sha(compiled) == src['body_sha256'] == w['target_body_sha256']
                  and compiled == raw[a-4096:b-4096], w['id'])
            seen[w['id']] = (a, b-a, w['label'])
    return seen


def classify(name, label):
    if 'do_reserve_and_handle' in name:
        return 'do_reserve_and_handle'
    if 'rmp6encode' in name:
        if 'write_str' in name:
            return ('buffered' if label.endswith('BufWriter') else 'vector') + ' write_str'
        return next(key for key in ('write_map_len', 'write_array_len') if key in name)


def compare_local(build, selected):
    # Independent countercheck on helper bodies in the *same* Cargo build.
    deps = Path(build) / 'x86_64-unknown-linux-gnu/release/deps'
    found = {}
    for path in sorted(deps.glob('consensus_rmp_batch31-*.rcgu.o')):
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym.name not in selected or sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                section = elf.get_section(sym['st_shndx'])
                body = section.data()
                check(sym['st_size'] == len(body) and sym['st_value'] == 0, sym.name)
                rela = elf.get_section_by_name('.rela'+section.name)
                fields = [dict(offset=r['r_offset'], kind=r['r_info_type'], width=4,
                               addend=r['r_addend']) for r in rela.iter_relocations()]
                key, target = selected[sym.name]
                diff = compare(body, target, fields)['non_relocation_difference_offsets'] \
                    if len(body) == len(target) else None
                found[key] = (len(body), len(target), diff)
    for key in sorted(found):
        print(key, 'local/target lengths, non-relocation differences', found[key])
    check(found == {'write_map_len': (735, 735, [21, 23, 24]),
                    'write_array_len': (735, 735, [21, 23, 24]),
                    'buffered write_str': (1307, 1201, None),
                    'vector write_str': (532, 650, None),
                    'do_reserve_and_handle': (142, 142, [])}, found)


def main(build):
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    doc = json.loads((PACKET / 'census.json').read_bytes())
    check(sha(raw) == doc['target_sha256'] == SHA, 'capture')
    print('RE-008 #3926 node115', SHA)
    table = helpers(raw)
    sources = (PACKET / 'bodies.bin').read_bytes()
    counts = dict.fromkeys(WRITERS, 0)
    selected = {}
    for rec in doc['records']:
        a, b = rec['start'], rec['end']
        target = raw[a-4096:b-4096]
        off = rec['source_offset']
        source = sources[off:off+b-a]
        check(sha(source) == rec['source_body_sha256'], hex(a))
        for r in rec['relocations']:
            key = classify(r['symbol'], rec['label'])
            if not key:
                continue
            dst, n, label = table[WRITERS[key]]
            i = r['offset']
            check(key.split()[-1] in label and r['kind'] == 4 and r['addend'] == -4
                  and source[i-1] == 0xe8 and source[i:i+4] == bytes(4), key)
            expected = struct.pack('<i', dst - (a+i+4))
            actual = target[i:i+4]
            check(actual == expected, (hex(a), i))
            wrong = struct.pack('<i', dst+1 - (a+i+4))
            check(wrong != actual, 'interior target accepted')
            selected[r['symbol']] = (key, raw[dst-4096:dst+n-4096])
            counts[key] += 1
    print('PLT32 predictions', counts)
    check(list(counts.values()) == [9, 6, 20, 1, 57], counts)
    compare_local(build, selected)


if __name__ == '__main__':
    main(sys.argv[1])

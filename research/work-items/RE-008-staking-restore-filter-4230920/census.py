"""Static RE-008 restore filter comparison. Run from repository root."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-staking-restore-filter-4230920'
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Csave-temps',
         'probe.rs', '-o', 'lib.so']
SCAN, SEARCH, MEMCMP = 0x4230920, 0x455a9e0, 0x64dfb50
SPECS = {
    SCAN: ('3ops8function5impls', 391, [(0x33, 9, 'memcmp', MEMCMP),
             (0xe2, 9, 'memcmp', MEMCMP), (0x16e, 4, '16binary_search_by', SEARCH)]),
    SEARCH: ('16binary_search_by', 455, [(off, 9, 'memcmp', MEMCMP)
             for off in (0x44, 0xe0, 0x10a, 0x16d, 0x198)]),
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def record(data, offset):
    n, = struct.unpack_from('<I', data, offset)
    result = data[offset:offset + 4 + n]
    check(n and len(result) == n + 4, 'frame size')
    return result


def build(source):
    out = {}
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        Path(tmp, 'probe.rs').write_bytes(source)
        subprocess.run(FLAGS, cwd=tmp, check=True)
        for path in Path(tmp).glob('lib.probe.*.rcgu.o'):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = obj.get_section_by_name('.symtab')
            for symbol in symbols.iter_symbols():
                if not symbol['st_size'] or symbol['st_info'].type != 'STT_FUNC':
                    continue
                for va, (name, _, _) in SPECS.items():
                    if name not in symbol.name:
                        continue
                    idx = symbol['st_shndx']
                    sec = obj.get_section(idx)
                    body = sec.data()
                    check(va not in out and len(body) == symbol['st_size'] and
                          symbol['st_value'] == 0, 'nonunique or partial section')
                    rel = obj.get_section_by_name('.rela' + sec.name)
                    fields = [(r['r_offset'], r['r_info_type'],
                               symbols.get_symbol(r['r_info_sym']).name, r['r_addend'])
                              for r in rel.iter_relocations()]
                    frame = obj.get_section_by_name('.eh_frame').data()
                    edge, = [r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                             if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == idx]
                    check(edge['r_info_type'] == 2 and edge['r_addend'] == 0, 'frame PC32')
                    start = edge['r_offset'] - 8
                    fde = record(frame, start)
                    cie = record(frame, start + 4 - struct.unpack_from('<I', fde, 4)[0])
                    out[va] = body, fields, cie, fde, symbol.name
    check(out[SCAN][1][-1][2] == out[SEARCH][-1], 'call symbol')
    check(out.keys() == SPECS.keys(), 'missing symbol')
    return out


def place(va, body, fields):
    _, size, specs = SPECS[va]
    check(len(body) == size and len(fields) == len(specs), 'extent or relocation count')
    result = bytearray(body)
    for (off, kind, symbol, addend), (at, expected, fragment, dest) in zip(fields, specs):
        check((off, kind, addend) == (at, expected, -4) and fragment in symbol, 'relocation')
        check(body[off:off+4] == bytes(4), 'RELA field')
        struct.pack_into('<i', result, off, dest + addend - (va + off))
    return bytes(result)


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    check(r['start'] == SCAN and r['placed_sha256'] == bodies_sha == r['target_sha256'], 'restore filter')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Restore filter for absent signer keys (0x4230920)', start=SCAN, end=r['end'],
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Complete #115 FDE and rustc 1.95.0 section, three placements from shared search and memcmp GOT',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def run(write):
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), version)
    binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == DIGEST, 'target')
    source = (HERE / 'probe.rs').read_bytes()
    built = build(source)
    check(built == build(source), 'double build')
    placed = {va: place(va, *built[va][:2]) for va in SPECS}
    elf = ELFFile(io.BytesIO(binary))
    frames = eh_frame_records(binary)[1]
    text = elf.get_section_by_name('.text')
    eh = elf.get_section_by_name('.eh_frame')

    def read(section, va, length):
        offset = section['sh_offset'] + va - section['sh_addr']
        check(0 <= va - section['sh_addr'] <= section['sh_size'] - length, 'outside section')
        return binary[offset:offset+length]

    def edge(site, opcode, dest):
        ins = read(text, site, len(opcode)+4)
        check(ins.startswith(opcode) and site + len(ins) + int.from_bytes(
            ins[-4:], 'little', signed=True) == dest, hex(site))
        return ins.hex()

    edges = {hex(site): edge(site, bytes.fromhex(op), dest) for site, op, dest in [
        (0x3c1292b, 'ff15', 0x64e4f08), (0x3c375d0, 'e8', 0x451d9a0),
        (0x3c3765f, 'e8', 0x3d6eee0), (0x3c376b8, 'e8', 0x39038f0),
        (0x3d6ef06, 'e8', 0x37c5980), (0x3d6ef4d, 'e8', SCAN),
        (0x3d6ef59, 'e8', 0x37c5980), (0x3d6f165, 'e8', SEARCH),
        (0x3d6f0c3, 'ff15', MEMCMP)]}
    check(read(text, 0x3d6ef52, 4).hex() == '84c0752c', 'true branch')
    for start, end in [(0x3c374e0, 0x3c377a2), (0x3d6eee0, 0x3d6f252)]:
        caller, = [item for item in frames if item['start'] == start]
        check(caller['end'] == end, 'caller FDE')
    dyn = elf.get_section_by_name('.rela.dyn')
    slot, = [r for r in dyn.iter_relocations() if r['r_offset'] == MEMCMP]
    check(slot['r_info_type'] == 6 and elf.get_section(dyn['sh_link']).get_symbol(
        slot['r_info_sym']).name == 'memcmp', 'memcmp GOT')
    restore, = [r for r in dyn.iter_relocations() if r['r_offset'] == 0x64e4f08]
    check((restore['r_info_type'], restore['r_addend']) == (8, 0x3c374e0), 'restore slot')
    rows = []
    for va in SPECS:
        _, n, specs = SPECS[va]
        f, = [item for item in frames if item['start'] == va]
        check(f['end'] == va+n and f['lsda'] is None, 'FDE range or LSDA')
        target = read(text, va, n)
        body, fields, cie, fde, symbol = built[va]
        node_cie, node_fde = [record(binary, eh['sh_offset'] + f[k] - eh['sh_addr']) for k in ('cie','fde')]
        check(cie == node_cie and fde[12:].rstrip(b'\0') == node_fde[12:].rstrip(b'\0'), 'CFI')
        check(placed[va] == target, 'placed comparison')
        # Compare a shifted boundary, every bit-0 mutation and a +1 destination error per field.
        check(placed[va] != read(text, va+1, n) and placed[va] != target[:-1], 'boundary')
        for off in range(n):
            bad = bytearray(placed[va])
            bad[off] ^= 1
            check(bad != target, 'byte corruption')
        for off, _, _, dest in specs:
            bad = bytearray(placed[va])
            struct.pack_into('<i', bad, off, dest+1-4-va-off)
            check(bad != target, 'wrong destination')
        rows.append(dict(**f, raw=body.hex(), raw_sha256=sha(body), target_sha256=sha(target),
            raw_equal=sum(x == y for x, y in zip(body, target)), placed_sha256=sha(placed[va]),
            placed_equal=n, fields=fields, destinations=[hex(v[-1]) for v in specs],
            symbol=symbol, cie_hex=cie.hex(), target_cie=node_cie.hex(), object_fde=fde.hex(), target_fde=node_fde.hex()))
        print(hex(va), 'raw equal', rows[-1]['raw_equal'], '/', n, 'placed equal', n, '/', n)
    doc = dict(target=DIGEST, source=sha(source), rustc=version, flags=FLAGS, records=rows, edges=edges)
    for filename, value in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()),
                            ('bodies.bin', placed[SCAN])]:
        path = HERE / filename
        if write:
            path.write_bytes(value)
        check(path.read_bytes() == value, filename)
    print('PASS', DIGEST, 'double build, FDE/CFI, anchors, boundaries and corruption controls')


if __name__ == '__main__':
    run(sys.argv[1:] == ['--write'])

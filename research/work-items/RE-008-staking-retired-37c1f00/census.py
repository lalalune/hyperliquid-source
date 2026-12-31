"""Static RE-008 retirement owner comparison. Run from repository root."""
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
WINDOW_PREFIX = 'node115-staking-retired-37c1f00'
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=1', '-Clto=thin', '-Csave-temps',
         'probe.rs', '-o', 'lib.so']
FILE = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
SCAN, NEXT, MEMCMP = 0x37c1f00, 0x37c3db0, 0x64dfb50
SPECS = {
    SCAN: ('conflict', 490, [(0xd4, 4, '4next17', NEXT), (0x155, 9, 'memcmp', MEMCMP)]),
    NEXT: ('4next17', 552, [(0x20d, 2, '.data.rel.ro.', 0x646ebd8),
                            (0x213, 9, 'unwrap_failed', 0x64df830),
                            (0x21c, 2, '.data.rel.ro.', 0x646aa60),
                            (0x222, 9, 'unwrap_failed', 0x64df830)]),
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
                    if name != symbol.name and not (va == NEXT and name in symbol.name):
                        continue
                    idx = symbol['st_shndx']
                    sec = obj.get_section(idx)
                    body = sec.data()
                    check(va not in out and len(body) == symbol['st_size'] and
                          symbol['st_value'] == 0, 'nonunique or partial section')
                    rel = obj.get_section_by_name('.rela' + sec.name)
                    def ref(r):
                        sym = symbols.get_symbol(r['r_info_sym'])
                        if sym.name:
                            return sym.name
                        section = obj.get_section(sym['st_shndx'])
                        if r['r_info_type'] == 2:
                            line, column = {0x20d: (534, 47), 0x21c: (161, 36)}[r['r_offset']]
                            check(section.data()[8:] == struct.pack('<QII', len(FILE), line, column), 'Location')
                            ptr, = obj.get_section_by_name('.rela'+section.name).iter_relocations()
                            src = symbols.get_symbol(ptr['r_info_sym'])
                            check((ptr['r_info_type'], ptr['r_offset'], ptr['r_addend']) == (1, 0, 0)
                                  and obj.get_section(src['st_shndx']).data().startswith(FILE), 'source path')
                        return section.name
                    fields = [(r['r_offset'], r['r_info_type'], ref(r),
                               r['r_addend']) for r in rel.iter_relocations()]
                    frame = obj.get_section_by_name('.eh_frame').data()
                    edge, = [r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                             if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == idx]
                    check(edge['r_info_type'] == 2 and edge['r_addend'] == 0, 'frame PC32')
                    start = edge['r_offset'] - 8
                    fde = record(frame, start)
                    cie = record(frame, start + 4 - struct.unpack_from('<I', fde, 4)[0])
                    lsda = b''
                    if va == NEXT:
                        lsda_sec = obj.get_section_by_name('.gcc_except_table.' + symbol.name)
                        lsda = lsda_sec.data()
                        off = start + 4 - struct.unpack_from('<I', fde, 4)[0]
                        rels = {r['r_offset']: r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()}
                        for at, name in [(start+17, lsda_sec.name), (off+19, 'DW.ref.rust_eh_personality')]:
                            r = rels[at]
                            sym = symbols.get_symbol(r['r_info_sym'])
                            check((r['r_info_type'], r['r_addend']) == (2, 0)
                                  and (sym.name or obj.get_section(sym['st_shndx']).name) == name,
                                  'unwind reference')
                    out[va] = body, fields, cie, fde, lsda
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
    check(r['start'] == SCAN and r['placed_sha256'] == bodies_sha == r['target_sha256'], 'retired owner')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Protected retirement owner conflict (0x37c1f00)', start=SCAN, end=r['end'],
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Complete #115 FDE and rustc 1.95.0 section, two fields placed from alloc peer and memcmp GOT',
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
        (0x37c5b78, '488d3d', 0x646ebd8), (0x37c5b7f, 'ff15', 0x64df830),
        (0x37c5b87, '488d3d', 0x646aa60), (0x37c5b8e, 'ff15', 0x64df830),
        (0x3c37a64, 'e8', SCAN), (0x3c35c53, 'ff15', MEMCMP)]}
    check(read(text, 0x3c37a69, 8).hex() == '0fb654241080f201', 'caller tag')
    dyn = elf.get_section_by_name('.rela.dyn')
    slot, = [r for r in dyn.iter_relocations() if r['r_offset'] == MEMCMP]
    check(slot['r_info_type'] == 6 and elf.get_section(dyn['sh_link']).get_symbol(
        slot['r_info_sym']).name == 'memcmp', 'memcmp GOT')
    slots = {r['r_offset']: r['r_addend'] for r in dyn.iter_relocations()
             if r['r_info_type'] == 8 and r['r_offset'] in (0x646ebd8, 0x646aa60, 0x64df830)}
    check(slots == {0x646ebd8: 0x43a956, 0x646aa60: 0x43a956, 0x64df830: 0x1680c10}, 'panic slots')
    check(read(elf.get_section_by_name('.rodata'), 0x43a956, len(FILE)) == FILE, 'target file')
    for loc, line, col in [(0x646ebd8, 534, 47), (0x646aa60, 161, 36)]:
        check(read(elf.get_section_by_name('.data.rel.ro'), loc+8, 16)
              == struct.pack('<QII', len(FILE), line, col), 'target Location')
    rows = []
    for va in SPECS:
        _, n, specs = SPECS[va]
        f, = [item for item in frames if item['start'] == va]
        check(f['end'] == va+n and (f['lsda'] is None) == (va == SCAN), 'FDE range or LSDA')
        target = read(text, va, n)
        body, fields, cie, fde, lsda = built[va]
        node_cie, node_fde = [record(binary, eh['sh_offset'] + f[k] - eh['sh_addr']) for k in ('cie','fde')]
        if va == NEXT:
            check(cie[19:23] == bytes(4) and fde[17:21] == bytes(4), 'unplaced frame')
            check(cie[:19]+cie[23:] == node_cie[:19]+node_cie[23:] and
                  fde[12:17]+fde[21:] == node_fde[12:17]+node_fde[21:], 'iterator CFI')
            check(len(lsda) == 16 and lsda == read(elf.get_section_by_name('.gcc_except_table'),
                  f['lsda'], 16), 'iterator LSDA')
        else:
            check(cie == node_cie and fde[12:].rstrip(b'\0') == node_fde[12:].rstrip(b'\0'), 'scan CFI')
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
            lsda_hex=lsda.hex(), cie_hex=cie.hex(), target_cie=node_cie.hex(), object_fde=fde.hex(), target_fde=node_fde.hex()))
        print(hex(va), 'raw equal', rows[-1]['raw_equal'], '/', n, 'placed equal', n, '/', n)
    doc = dict(target=DIGEST, source=sha(source), rustc=version, flags=FLAGS, records=rows, edges=edges, panic_slots=slots)
    for filename, value in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()),
                            ('bodies.bin', placed[SCAN])]:
        path = HERE / filename
        if write:
            path.write_bytes(value)
        check(path.read_bytes() == value, filename)
    print('PASS', DIGEST, 'double build, FDE/CFI, anchors, boundaries and corruption controls')


if __name__ == '__main__':
    run(sys.argv[1:] == ['--write'])

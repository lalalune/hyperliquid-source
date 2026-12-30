"""RE-008. Follow the relocation symbols of the jailing drain, including failed comparisons."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = Path('src/node115-base/src/l1_map.rs')
MANIFEST = Path('research/work-items/RE-001-i3928-core-logic-wave2/jailing_harness/Cargo.toml')
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps']
DRAIN = 0x3676a30
# Explicit edge order in the caller. Each tuple is (object offset, target offset, destination).
EDGES = [(0x25, 0x25, 0x3ce5ff0), (0x76, 0x73, 0x3ce63b0), (0x95, 0x92, 0x458e100),
         (0xd9, 0xd6, 0x64df4a0), (0x147, 0x147, 0x390feb0), (0x179, 0x179, 0x3931db0),
         (0x183, 0x183, 0x458e100), (0x19d, 0x19d, 0x64df4a0), (0x1ce, 0x1ce, 0x64df4a0),
         (0x1d6, 0x1d6, 0x63f0a50), (0x1e8, 0x1e8, 0x36cdf70), (0x1f0, 0x1f0, 0x36d5620),
         (0x1f8, 0x1f8, 0x63f0a50), (0x1fe, 0x1fe, 0x64df4c0)]
MATCHES = {
    0x3ce5ff0: [0x64dfb50, 0x4551640, 0x3712f80, 0x3dbf930, 0x3937e90,
                0x456dcd0, 0x3cfe630, 0x63f0a50, 0x64df4c0],
    0x458e100: [0x452f0c0, 0x452f0c0, 0x452f0c0, 0x64df4c0, 0x452f0c0,
                0x4533930, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    0x36cdf70: [0x64df4a0, 0x3905a40],
    0x36d5620: [0x3931db0, 0x458e100, 0x64df4a0, 0x64df4a0, 0x63f0a50],
}
GOT = {0x64df4a0: '_rjem_sdallocx', 0x64df4c0: 'panic_in_cleanup', 0x64dfb50: 'memcmp'}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def record(b, off):
    size, = struct.unpack_from('<I', b, off)
    check(0 < size <= len(b) - off - 4, 'frame length')
    return b[off:off+size+4]


def unwind(obj, sym, syms):
    rel = obj.get_section_by_name('.rela.eh_frame')
    data = obj.get_section_by_name('.eh_frame').data()
    entries = {r['r_offset']: r for r in rel.iter_relocations()}
    edge, = [r for r in entries.values() if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']]
    check(edge['r_info_type'] == 2 and not edge['r_addend'], 'PC32')
    start = edge['r_offset'] - 8
    fde = record(data, start)
    base = start + 4 - struct.unpack_from('<I', fde, 4)[0]
    cie = record(data, base)
    lsda = obj.get_section_by_name('.gcc_except_table.' + sym.name)
    if lsda:
        for off, expected in [(start+17, lsda.name), (base+19, 'DW.ref.rust_eh_personality')]:
            r = entries[off]
            ref = syms.get_symbol(r['r_info_sym'])
            check(r['r_info_type'] == 2 and not r['r_addend'] and
                  (ref.name or obj.get_section(ref['st_shndx']).name) == expected, 'CFI relocation')
    return cie, fde, lsda.data() if lsda else b''


def functions(directory):
    out = {}
    for path in directory.glob('lib.probe.*.rcgu.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info'].type != 'STT_FUNC' or not sym['st_size']:
                continue
            section = obj.get_section(sym['st_shndx'])
            if sym['st_value'] or sym['st_size'] != section.data_size:
                continue
            rel = obj.get_section_by_name('.rela' + section.name)
            fields = []
            for r in rel.iter_relocations() if rel else []:
                callee = syms.get_symbol(r['r_info_sym'])
                name = callee.name or obj.get_section(callee['st_shndx']).name.removeprefix('.text.')
                fields.append((r['r_offset'], r['r_info_type'], name, r['r_addend']))
            if sym['st_size'] in (514,950,262,155,108,864,938,194,482):
                out.setdefault(sym.name, []).append((section.data(), fields, unwind(obj, sym, syms)))
    return out


def build(directory, deps, source):
    directory.mkdir()
    (directory / 'base.rs').write_bytes(BASE.read_bytes())
    (directory / 'probe.rs').write_bytes(source)
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run(FLAGS + ['-L', 'dependency=' + str(deps), '--extern',
                   'tikv_jemallocator=' + str(jem), 'probe.rs', '-o', 'lib.so'], cwd=directory, check=True)
    return functions(directory)


def place(va, body, fields, targets):
    result = bytearray(body)
    for (off, kind, name, addend), dest in zip(fields, targets, strict=True):
        check(addend == -4 and body[off:off+4] == bytes(4), 'RELA')
        check(kind == (9 if dest in GOT else 4), 'relocation kind')
        if dest in GOT:
            check(GOT[dest] in name, 'GOT symbol')
        struct.pack_into('<i', result, off, dest + addend - va - off)
    return bytes(result)


def compare(obj, binary):
    section = ELFFile(io.BytesIO(binary)).get_section_by_name('.text')
    frames = {f['start']: f for f in eh_frame_records(binary)[1]}

    def at(va, n):
        delta = va - section['sh_addr']
        check(0 <= delta <= section.data_size - n, 'text')
        start = section['sh_offset'] + delta
        return binary[start:start+n]

    check(frames[0x3c3c260]['end'] == 0x3c3cfb1, 'caller')
    check(at(0x3c3c7cc, 5) == b'\xe8' + struct.pack('<i', DRAIN - 0x3c3c7d1), 'caller edge')
    (body, fields, _), = obj['take_votes']
    symbols = {DRAIN: 'take_votes'}
    for (off, kind, name, _), (src, dst, callee) in zip(fields, EDGES, strict=True):
        check(off == src and symbols.setdefault(callee, name) == name, 'inconsistent edge')
        opcode = b'\xff\x15' if kind == 9 else b'\xe8'
        check(at(DRAIN + dst - len(opcode), len(opcode)+4) == opcode +
              struct.pack('<i', callee - DRAIN - dst - 4), hex(callee))
    rows = []
    for va in [DRAIN, *MATCHES, 0x3ce63b0, 0x390feb0, 0x3931db0]:
        symbol = symbols[va]
        (raw, rel, (cie, fde, lsda)), = obj[symbol]
        f = frames[va]
        n = f['end'] - va
        target = at(va, n)
        row = dict(frame=f, symbol=symbol, raw=raw.hex(), fields=rel, target_sha256=sha(target),
                   target_length=n, object_length=len(raw))
        elf = ELFFile(io.BytesIO(binary))
        eh = elf.get_section_by_name('.eh_frame')
        ex = elf.get_section_by_name('.gcc_except_table')
        node_cie, node_fde = [record(binary, eh['sh_offset'] + f[k] - eh['sh_addr']) for k in ('cie','fde')]
        check(bool(lsda) == (f['lsda'] is not None), 'LSDA presence')
        if lsda:
            start = ex['sh_offset'] + f['lsda'] - ex['sh_addr']
            target_lsda = binary[start:start+len(lsda)]
            check(cie[19:23] == fde[17:21] == bytes(4), 'CFI holes')
            cfi_equal = (cie[:19]+cie[23:] == node_cie[:19]+node_cie[23:] and
                         fde[12:17]+fde[21:].rstrip(bytes(1)) == node_fde[12:17]+node_fde[21:].rstrip(bytes(1)))
        else:
            target_lsda = b''
            cfi_equal = cie == node_cie and fde[12:].rstrip(bytes(1)) == node_fde[12:].rstrip(bytes(1))
        row.update(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), target_cie=node_cie.hex(),
                   target_fde=node_fde.hex(), target_lsda_prefix=target_lsda.hex(), cfi_equal=cfi_equal)
        if va in MATCHES:
            check(cfi_equal and lsda == target_lsda, 'unwind '+hex(va))
        if va in MATCHES or va == DRAIN:
            destinations = MATCHES.get(va, [x[2] for x in EDGES])
            check(len(raw) == n, 'extent')
            placed = place(va, raw, rel, destinations)
            diffs = [i for i in range(n) if placed[i] != target[i]]
            check(len(diffs) == (229 if va == DRAIN else 0), 'unexpected difference count')
            row.update(placed_sha256=sha(placed), destinations=destinations, differences=diffs,
                       raw_equal=sum(a == b for a, b in zip(raw, target)), placed_equal=n-len(diffs))
            if va in MATCHES:
                check(placed != at(va+1, n) and placed != target[:-1], 'boundary control')
                for i in range(len(rel)):
                    wrong = destinations.copy()
                    wrong[i] += 1 if wrong[i] not in GOT else 0
                    if wrong[i] in GOT:
                        wrong[i] = 0x64df4c0 if wrong[i] != 0x64df4c0 else 0x64df4a0
                        try:
                            place(va, raw, rel, wrong)
                        except ValueError:
                            continue
                        raise ValueError('accepted wrong GOT')
                    check(place(va, raw, rel, wrong) != target, 'wrong call target')
                for i in range(n):
                    bad = bytearray(placed)
                    bad[i] ^= 1
                    check(bad != target, 'corruption')
            if va == 0x36d5620:
                check([r[2] for r in rel[:2]] == [symbols[0x3931db0], symbols[0x458e100]], 'drop edges')
        else:
            check((len(raw), n) == {0x3ce63b0:(864,880), 0x390feb0:(938,938),
                                  0x3931db0:(194,201)}[va], 'unmatched extents')
            if len(raw) == n:
                mask = {i for off, kind, _, add in rel for i in range(off,off+4)
                        if kind in (4,9,2) and add == -4}
                row['outside_rela_differences'] = [i for i in range(n) if raw[i] != target[i] and i not in mask]
                check(row['outside_rela_differences'], 'expected differing iterator')
        rows.append(row)
    return rows


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == NODE, 'digest')
    source = (HERE / 'probe.rs').read_bytes()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), 'compiler')
    cache = Path('work/jem6').resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--manifest-path', MANIFEST,
                    '--target-dir', cache, '-p', 'tikv-jemallocator', '--release', '-j4'], check=True)
    deps = cache / 'release/deps'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        first = build(root/'first', deps, source)
        rows = compare(first, binary)
        check(rows == compare(build(root/'second', deps, source), binary), 'two builds')
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', 'probe.rs', '-o', 'tests'],
                       cwd=root/'first', check=True)
        subprocess.run(['./tests', '--test-threads=1'], cwd=root/'first', check=True)
        alt = source.replace(b'let row = t.targets.remove(k)?;\n    let mut bucket = row.0;',
                             b'let (mut bucket, _) = t.targets.remove(k)?;')
        (other, _, _), = build(root/'control', deps, alt)['take_votes']
        check(len(other) == 482, 'destructuring control')
    for row in rows:
        print(hex(row['frame']['start']), 'object/target', row['object_length'], row['target_length'],
              'raw/placed equal', row.get('raw_equal'), row.get('placed_equal'))
    result = dict(node=NODE, rustc=version, flags=FLAGS, edges=EDGES, probe_sha256=sha(source),
                  base_sha256=sha(BASE.read_bytes()), lock_sha256=sha(MANIFEST.with_name('Cargo.lock').read_bytes()),
                  destructured_sha256=sha(other), records=rows)
    record = HERE / 'records.json'
    data = json.dumps(result, indent=2) + '\n'
    if sys.argv[1:] == ['--write']:
        record.write_text(data, encoding="utf-8")
    check(record.read_text(encoding="utf-8") == data, 'records changed')
    print('PASS', NODE, 'two builds, edge and corruption controls, 482-byte destructuring control')


if __name__ == '__main__':
    main()

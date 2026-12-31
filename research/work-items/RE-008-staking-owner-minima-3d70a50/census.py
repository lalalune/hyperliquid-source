"""RE-008 #3928. Compare the minimum-stake projection before ranking."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
COMMON = Path('research/work-items/RE-008-staking-jail-weights-3d6f520/census.py')
spec = importlib.util.spec_from_file_location('jail_weights', COMMON)
util = importlib.util.module_from_spec(spec)
spec.loader.exec_module(util)
check, sha = util.check, util.sha
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-staking-owner-minima-3d70a50'
REL = 'research/work-items/RE-008-staking-owner-minima-3d70a50'
PROJECT, TREE, RESERVE = 0x3d70a50, 0x37c2ef0, 0x43bd910
ERROR, MALLOC, FREE, PANIC = 0x64df498, 0x64df480, 0x64df4a0, 0x64df830
LOC = {0x646ebd8: (534, 47), 0x646aa60: (161, 36)}
DEST = {
    PROJECT: [TREE, ERROR, MALLOC, TREE, RESERVE, ERROR, FREE, 0x63f0a50],
    RESERVE: [ERROR, 0x43bd550, ERROR],
    TREE: [0x646ebd8, PANIC, 0x646aa60, PANIC],
}
DIRECT = {TREE: '4next17', RESERVE: 'do_reserve_and_handle',
          0x43bd550: 'finish_grow', 0x63f0a50: '_Unwind_Resume'}
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Clto=thin', '-Csave-temps', '-Cllvm-args=-inline-threshold=150']


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    check(r['start'] == PROJECT and r['end'] == 0x3d70db0, 'extent')
    check(r['placed_sha256'] == r['target_sha256'] == bodies_sha, 'hash')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Active owner minimum stake projection (0x3d70a50)', start=PROJECT, end=r['end'],
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Full #115 FDE and rustc 1.95.0 section with eight PC-relative placements',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def build(directory, deps, source, units):
    directory.mkdir()
    (directory/'probe.rs').write_bytes(source)
    (directory/'base.rs').write_bytes(util.BASE.read_bytes())
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run(FLAGS + [f'-Ccodegen-units={units}', '-L', 'dependency='+str(deps), '--extern',
                   'tikv_jemallocator='+str(jem), 'probe.rs', '-o', 'lib.so'], cwd=directory, check=True)
    out = {}
    for p in directory.glob('lib.probe.*.rcgu.o'):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info'].type != 'STT_FUNC' or not sym['st_size']:
                continue
            if 'btree..map..Iter' in sym.name and '4next17' in sym.name:
                va = TREE
            elif units == 16 and 'spec_from_iter_nested' in sym.name:
                va = PROJECT
            elif units == 16 and 'do_reserve_and_handle' in sym.name:
                va = RESERVE
            else:
                continue
            sec = obj.get_section(sym['st_shndx'])
            check(not sym['st_value'] and sec.data_size == sym['st_size'] and va not in out, 'unique symbol')
            fields = []
            for r, dest in zip(obj.get_section_by_name('.rela'+sec.name).iter_relocations(), DEST[va], strict=True):
                ref = syms.get_symbol(r['r_info_sym'])
                name = ref.name or obj.get_section(ref['st_shndx']).name.removeprefix('.text.')
                if dest in LOC and units == 1:
                    data = obj.get_section(ref['st_shndx'])
                    check(data.data() == struct.pack('<QQII', 0, len(util.FILE), *LOC[dest]), 'Location')
                    ptr, = obj.get_section_by_name('.rela'+data.name).iter_relocations()
                    check((ptr['r_info_type'], ptr['r_addend'], ptr['r_offset']) == (1, 0, 0), 'path pointer')
                    path = obj.get_section(syms.get_symbol(ptr['r_info_sym'])['st_shndx'])
                    check(path.data().startswith(util.FILE), 'path')
                fields.append((r['r_offset'], r['r_info_type'], name, r['r_addend']))
            out[va] = sym.name, sec.data(), fields, util.unwind(obj, sym, syms)
    if units == 16:
        refs = out[PROJECT][2]
        check(refs[0][2] == refs[3][2] == out[TREE][0] and refs[4][2] == out[RESERVE][0], 'shared callees')
    return out


def place(va, raw, fields):
    b = bytearray(raw)
    for (off, kind, name, add), dest in zip(fields, DEST[va], strict=True):
        check(add == -4 and b[off:off+4] == bytes(4), 'RELA')
        if dest in LOC:
            check(kind == 2 and name.startswith('.data.rel.ro.'), 'location')
        elif dest in DIRECT:
            check(kind == 4 and DIRECT[dest] in name, 'direct symbol')
        else:
            check(kind == 9 and util.GOT[dest] in name, 'slot symbol')
        struct.pack_into('<i', b, off, dest + add - off - va)
    return bytes(b)


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == NODE == util.NODE, 'target')
    elf = ELFFile(io.BytesIO(binary))

    def read(sec_name, addr, size):
        sec = elf.get_section_by_name(sec_name)
        start = addr-sec['sh_addr']
        check(0 <= start <= sec.data_size-size, 'section range')
        pos = sec['sh_offset']+start
        return binary[pos:pos+size]

    rel = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for addr, dest in {**util.SLOTS, **dict.fromkeys(LOC, 0x43a956)}.items():
        check((rel[addr]['r_info_type'], rel[addr]['r_addend']) == (8, dest), 'relative slot')
    for addr, lc in LOC.items():
        check(read('.data.rel.ro', addr, 24) == struct.pack('<QQII', 0, len(util.FILE), *lc), 'Location')
    check(read('.rodata', 0x43a956, len(util.FILE)) == util.FILE, 'target path')
    frames = {f['start']: f for f in util.eh_frame_records(binary)[1]}
    check(frames[0x4224b30]['end'] == 0x42258c8, 'caller')
    check(read('.text', 0x4224c9b, 5) == b'\xe8'+struct.pack('<i', PROJECT-0x4224ca0), 'edge')
    src = (HERE/'probe.rs').read_bytes()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), 'compiler')
    cache = Path('work/jem6').resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--manifest-path', util.MANIFEST,
                    '--target-dir', cache, '-p', 'tikv-jemallocator', '--release', '-j4'], check=True)
    deps = cache/'release/deps'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        for units in (16, 1):
            obj = build(root/str(units), deps, src, units)
            check(obj == build(root/f'again{units}', deps, src, units), 'double build')
            if units == 16:
                primary = obj
            else:
                peer = obj[TREE]
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', 'probe.rs', '-o', 'tests'],
                       cwd=root/'16', check=True)
        subprocess.run(['./tests', '--test-threads=1'], cwd=root/'16', check=True)
        control = build(root/'control', deps, src.replace(b'stake.0', b'stake.1'), 16)[PROJECT]
    rows = []
    for va, (name, raw, fields, (cie, fde, lsda)) in [(PROJECT, primary[PROJECT]), (RESERVE, primary[RESERVE]),
                                                     (TREE, peer), (TREE, primary[TREE])]:
        f = frames[va]
        target = read('.text', va, f['end']-va)
        row = dict(**f, symbol=name, raw=raw.hex(), fields=fields, target_sha256=sha(target),
                   cie_hex=cie.hex(), fde_hex=fde.hex(), lsda_hex=lsda.hex())
        rows.append(row)
        if len(raw) != len(target):
            check(va == TREE and len(raw) == 520 and len(target) == 552 and len(rows) == 4, 'extent')
            print('16-unit tree extent mismatch', len(raw), len(target))
            continue
        placed = place(va, raw, fields)
        check(placed == target and placed != target[:-1] and placed != read('.text', va+1, len(raw)), 'body')
        if va == PROJECT:
            body = placed
            changed = place(va, control[1], control[2])
            check(len(changed) == len(placed) and changed != placed, 'current stake control')
            for at, minimum, current in [(0x85, '488b1a', '488b5a08'), (0x241, '488b2a', '488b6a08')]:
                check(placed[at:at+3].hex() == minimum and changed[at:at+4].hex() == current, 'stake load')
            print('second-word control length', len(changed), 'hash', sha(changed))
        for i in range(len(raw)):
            bad = bytearray(placed)
            bad[i] ^= 1
            check(bad != target, 'corruption')
        for i, (off, kind, ref, add) in enumerate(fields):
            wrong = fields.copy()
            wrong[i] = (off, kind, ref, add+1)
            try:
                place(va, raw, wrong)
            except ValueError:
                pass
            else:
                raise ValueError('accepted addend')
            bad = bytearray(placed)
            struct.pack_into('<i', bad, off, DEST[va][i]+1+add-va-off)
            check(bad != target, 'wrong destination')
        eh = elf.get_section_by_name('.eh_frame')
        tc, tf = [util.record(binary, eh['sh_offset'] + f[k] - eh['sh_addr']) for k in ('cie', 'fde')]
        check(bool(lsda) == (f['lsda'] is not None), 'LSDA presence')
        if lsda:
            check(read('.gcc_except_table', f['lsda'], len(lsda)) == lsda, 'LSDA')
            check(cie[:19]+cie[23:] == tc[:19]+tc[23:] and
                  fde[12:17]+fde[21:].rstrip(bytes(1)) == tf[12:17]+tf[21:].rstrip(bytes(1)), 'CFI')
        else:
            check(cie == tc and fde[12:].rstrip(bytes(1)) == tf[12:].rstrip(bytes(1)), 'CFI')
        row.update(target_cie=tc.hex(), target_fde=tf.hex(), destinations=DEST[va],
                   raw_equal=sum(x == y for x, y in zip(raw, target)), placed_sha256=sha(placed))
        print(hex(va), 'raw', row['raw_equal'], 'placed', len(placed), 'LSDA', len(lsda))
    doc = dict(target=NODE, compiler=version, flags=FLAGS, source=sha(src), helper=sha(COMMON.read_bytes()),
               base=sha(util.BASE.read_bytes()), lock=sha(util.MANIFEST.with_name('Cargo.lock').read_bytes()),
               records=rows, control_raw=control[1].hex(), control_fields=control[2])
    for file, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print('PASS', NODE, 'two builds per configuration, first-word projection and corruption controls')


if __name__ == '__main__':
    main()

"""RE-008 #3928. Compare withdrawal collection and pending-map helpers."""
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
WINDOW_PREFIX = 'node115-staking-drain-collect-3d70460'
REL = 'research/work-items/RE-008-staking-drain-collect-3d70460'
PROJECT, STEP, RESERVE = 0x3d70460, 0x3d6b810, 0x43bd910
DROP, TREE, COPY = 0x3d904b0, 0x390ae50, 0x64df508
ENTRY, REMOVE, DEFAULT = 0x3cd4de0, 0x3ce7f00, 0x3f153c0
FREE, RESUME = util.FREE, 0x63f0a50
GOT = {**util.GOT, COPY: 'memcpy'}
DEST = {
    PROJECT: [STEP, DROP, util.ERROR, 0x64df480, COPY, STEP, RESERVE, DROP, DROP,
              FREE, RESUME, util.PANIC, DROP, RESUME, util.PANIC],
    DROP: [FREE, FREE, TREE, FREE, TREE, FREE, FREE, FREE, FREE, FREE, RESUME],
    RESERVE: [util.ERROR, 0x43bd550, util.ERROR],
    ENTRY: [0x3db8990, 0x3908d80, 0x4557ad0, 0x3885ce0, FREE, 0x3908d80, util.MEMCMP, RESUME, RESUME],
    REMOVE: [0x3902ad0, 0x4557ad0, 0x3db8990, 0x3908d80, 0x4574800, RESUME],
}
DIRECT = {STEP: '4next17', DROP: 'drop_in_place', TREE: 'dying_next', RESERVE: 'do_reserve_and_handle',
          0x43bd550: 'finish_grow', RESUME: '_Unwind_Resume', 0x3db8990: 'spec_from_iter',
          0x3908d80: 'dying_next', 0x4557ad0: 'binary_search_by', 0x3885ce0: 'FromIterator',
          0x3902ad0: '6remove17', 0x4574800: 'wrap_copy'}
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Clto=thin', '-Csave-temps', '-Ccodegen-units=16',
         '-Cllvm-args=-threads=2']


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    check(r['start'] == PROJECT and r['end'] == 0x3d70750, 'extent')
    check(r['placed_sha256'] == r['target_sha256'] == bodies_sha, 'hash')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Withdrawal batch collection before balance debits (0x3d70460)', start=PROJECT, end=r['end'],
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Full #115 FDE and rustc 1.95.0 section with fifteen PC-relative placements',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def build(directory, deps, source):
    directory.mkdir()
    (directory/'l1_map.rs').write_bytes(util.BASE.read_bytes())
    (directory/'probe.rs').write_bytes(source)
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run(FLAGS + ['-L', 'dependency='+str(deps), '--extern',
                   'tikv_jemallocator='+str(jem), 'probe.rs', '-o', 'lib.so'], cwd=directory, check=True)
    out = {}
    for p in directory.glob('lib.probe.*.rcgu.o'):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info'].type != 'STT_FUNC' or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            if 'spec_from_iter_nested' in sym.name:
                va = PROJECT
            elif 'Inspect' in sym.name and '4next17' in sym.name:
                va = STEP
            elif 'Inspect' in sym.name and 'drop_in_place' in sym.name:
                va = DROP
            elif 'L1Map' in sym.name and '5entry17' in sym.name:
                va = ENTRY
            elif 'L1Map' in sym.name and '6remove17' in sym.name:
                va = REMOVE
            elif '10or_default17' in sym.name:
                va = DEFAULT
            elif 'do_reserve_and_handle' in sym.name:
                va = RESERVE
            elif 'dying_next' in sym.name and sym['st_size'] == 938:
                va = TREE
            else:
                continue
            check(not sym['st_value'] and sec.data_size == sym['st_size'] and va not in out, 'unique symbol')
            fields = []
            for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                ref = syms.get_symbol(r['r_info_sym'])
                name = ref.name or obj.get_section(ref['st_shndx']).name.removeprefix('.text.')
                fields.append((r['r_offset'], r['r_info_type'], name, r['r_addend']))
            out[va] = sym.name, sec.data(), fields, util.unwind(obj, sym, syms)
    for va in (PROJECT, DROP):
        for dest, field in zip(DEST[va], out[va][2], strict=True):
            if dest in out:
                check(field[2] == out[dest][0], 'callee identity')
    for helper in (TREE, ENTRY, REMOVE, DEFAULT):
        check(out[helper][0] in [x[2] for x in out[STEP][2]], 'iterator edge')
    return out


def place(va, raw, fields):
    b = bytearray(raw)
    for (off, kind, name, add), dest in zip(fields, DEST[va], strict=True):
        check(add == -4 and b[off:off+4] == bytes(4), 'RELA')
        if dest in DIRECT:
            check(kind == 4 and DIRECT[dest] in name, 'direct symbol')
        else:
            check(kind == 9 and GOT[dest] in name, 'slot symbol')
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

    util.verify_data(binary)
    frames = {f['start']: f for f in util.eh_frame_records(binary)[1]}
    check(frames[0x3c3b790]['end'] == 0x3c3b8d5, 'caller')
    for caller, dest in [(0x3c3b87f, PROJECT), (0x3c3b8c2, 0x3d5dfb0),
                         (0x3d6b9be, ENTRY), (0x3d6b9c6, DEFAULT), (0x3d6ba17, REMOVE)]:
        check(read('.text', caller, 5) == b'\xe8'+struct.pack('<i', dest-caller-5), 'edge')
    check(all(a in frames for a in DIRECT if a != RESUME), 'call destinations')
    copy, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
    check(copy['r_info_type'] == 6 and elf.get_section_by_name('.dynsym').get_symbol(
        copy['r_info_sym']).name == 'memcpy', 'copy slot')
    src = (HERE/'probe.rs').read_bytes()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), 'compiler')
    cache = Path('work/jem6').resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--manifest-path', util.MANIFEST,
                    '--target-dir', cache, '-p', 'tikv-jemallocator', '--release', '-j4'], check=True)
    deps = cache/'release/deps'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        primary = build(root/'16', deps, src)
        check(primary == build(root/'again', deps, src), 'double build')
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', 'probe.rs', '-o', 'tests'],
                       cwd=root/'16', check=True)
        subprocess.run(['./tests', '--test-threads=1'], cwd=root/'16', check=True)
        altered = src.replace(b'amount: u64,', b'amount: u64, extra: u64,')
        check(altered != src, 'control source')
        control = build(root/'control', deps, altered)[PROJECT]
        check(control[1] != primary[PROJECT][1], 'wider row')
        print('wider row', len(control[1]), sha(control[1]))
    rows = []
    for va in [*DEST, STEP, DEFAULT, TREE]:
        key = va
        name, raw, fields, (cie, fde, lsda) = primary[key]
        f = frames[va]
        target = read('.text', va, f['end']-va)
        row = dict(**f, role=hex(va), symbol=name, raw=raw.hex(), fields=fields, target_sha256=sha(target),
                   cie_hex=cie.hex(), fde_hex=fde.hex(), lsda_hex=lsda.hex())
        rows.append(row)
        if key not in DEST:
            if va == TREE:
                mask = {off+i for off, _, _, _ in fields for i in range(4)}
                diffs = [i for i, (x, y) in enumerate(zip(raw, target)) if i not in mask and x != y]
                check(len(raw) == len(target) and diffs, 'tree mismatch')
                row['outside_rela'] = len(diffs)
                print(hex(va), len(raw), 'differences outside RELA', len(diffs))
                continue
            check(len(raw) != len(target), 'review helper')
            print(hex(va), 'different extents', len(raw), len(target))
            continue
        placed = place(va, raw, fields)
        check(placed == target and placed != target[:-1] and placed != read('.text', va+1, len(raw)), 'body')
        if va == PROJECT:
            body = placed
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
    doc = dict(target=NODE, compiler=version, flags=FLAGS, source=sha(src), base=sha(util.BASE.read_bytes()), helper=sha(COMMON.read_bytes()),
               lock=sha(util.MANIFEST.with_name('Cargo.lock').read_bytes()),
               records=rows, control_raw=control[1].hex(), control_fields=control[2])
    for file, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print('PASS', NODE, 'two builds, withdrawal collector and corruption controls')


if __name__ == '__main__':
    main()

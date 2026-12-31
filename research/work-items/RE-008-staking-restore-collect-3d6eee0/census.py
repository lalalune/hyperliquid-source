"""RE-008 #3928. Compare restore key collection and its search helpers."""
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
WINDOW_PREFIX = 'node115-staking-restore-collect-3d6eee0'
REL = 'research/work-items/RE-008-staking-restore-collect-3d6eee0'
PROJECT, STEP, RESERVE = 0x3d6eee0, 0x37c5980, 0x43bd910
FIRST, SEARCH, RING = 0x4230920, 0x35bdfb0, 0x455a9e0
DEST = {
    PROJECT: [STEP, FIRST, STEP, 0x64df480, STEP, STEP, util.MEMCMP, SEARCH, RING,
              RESERVE, util.ERROR, util.FREE, 0x63f0a50],
    RESERVE: [util.ERROR, 0x43bd550, util.ERROR],
    RING: [util.MEMCMP] * 5,
    SEARCH: [util.MEMCMP],
}
DIRECT = {STEP: 'Keys$u20$as', FIRST: '8call_mut17', SEARCH: '5probe4find17',
          RING: 'binary_search_by', RESERVE: 'do_reserve_and_handle',
          0x43bd550: 'finish_grow', 0x63f0a50: '_Unwind_Resume'}
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Clto=thin', '-Csave-temps', '-Ccodegen-units=16',
         '-Cllvm-args=-threads=2', '-Cllvm-args=-import-instr-limit=150',
         '-Cllvm-args=-inline-threshold=200']


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    check(r['start'] == PROJECT and r['end'] == 0x3d6f252, 'extent')
    check(r['placed_sha256'] == r['target_sha256'] == bodies_sha, 'hash')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Restore keys missing from active and retired signers (0x3d6eee0)', start=PROJECT, end=r['end'],
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Full #115 FDE and rustc 1.95.0 section with thirteen PC-relative placements',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def build(directory, deps, source):
    directory.mkdir()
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
            elif 'search_tree' in sym.name and bytes.fromhex('410fb78646020000') in sec.data():
                va = SEARCH
            elif 'btree..map..Iter' in sym.name and '4next17' in sym.name:
                va = 'inner_step'
            else:
                match = [addr for addr, tag in DIRECT.items() if tag in sym.name]
                if not match or match[0] not in (STEP, FIRST, RING, RESERVE, SEARCH):
                    continue
                va = 'model_search' if match[0] == SEARCH else match[0]
            check(not sym['st_value'] and sec.data_size == sym['st_size'] and va not in out, 'unique symbol')
            fields = []
            for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                ref = syms.get_symbol(r['r_info_sym'])
                name = ref.name or obj.get_section(ref['st_shndx']).name.removeprefix('.text.')
                fields.append((r['r_offset'], r['r_info_type'], name, r['r_addend']))
            out[va] = sym.name, sec.data(), fields, util.unwind(obj, sym, syms)
    for dest, field in zip(DEST[PROJECT], out[PROJECT][2], strict=True):
        if dest in (STEP, FIRST, RING, RESERVE, SEARCH):
            callee = out['model_search' if dest == SEARCH else dest]
            check(field[2] == callee[0], 'callee identity')
    check(out[STEP][1] == bytes.fromhex('e900000000') and
          out[STEP][2] == [(1, 4, out['inner_step'][0], -4)], 'tree step')
    check('search_tree' in out[SEARCH][0] and out[SEARCH][0] != out['model_search'][0],
          'separate standard tree search')
    return out


def place(va, raw, fields):
    b = bytearray(raw)
    for (off, kind, name, add), dest in zip(fields, DEST[va], strict=True):
        check(add == -4 and b[off:off+4] == bytes(4), 'RELA')
        if dest in DIRECT:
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

    util.verify_data(binary)
    frames = {f['start']: f for f in util.eh_frame_records(binary)[1]}
    check(frames[0x3c374e0]['end'] == 0x3c377a2, 'caller')
    check(read('.text', 0x3c3765f, 5) == b'\xe8'+struct.pack('<i', PROJECT-0x3c37664), 'edge')
    check(all(a in frames for a in DIRECT if a != 0x63f0a50), 'call destinations')
    # Equality and insertion-edge tags, including the branch back to the iterator.
    check(read('.text', 0x35be073, 2) == bytes.fromhex('31c9') and
          read('.text', 0x35be09c, 7) == bytes.fromhex('b901000000ebd6'), 'search result tags')
    check(read('.text', 0x3d6f150, 14) == bytes.fromhex('80bc24f8000000000f84e2feffff'), 'skip hit')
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
        control = build(root/'control', deps, src.replace(b'!retired.contains(k)', b'retired.contains(k)'))[PROJECT]
        check(len(control[1]) == 886, 'inverted membership')
        print('inverted membership', len(control[1]), sha(control[1]))
    rows = []
    for key, va in [(a, a) for a in DEST] + [(FIRST, FIRST), (STEP, STEP), ('inner_step', STEP),
                                             ('model_search', SEARCH)]:
        name, raw, fields, (cie, fde, lsda) = primary[key]
        f = frames[va]
        target = read('.text', va, f['end']-va)
        row = dict(**f, role=key if isinstance(key, str) else hex(key), symbol=name, raw=raw.hex(), fields=fields, target_sha256=sha(target),
                   cie_hex=cie.hex(), fde_hex=fde.hex(), lsda_hex=lsda.hex())
        rows.append(row)
        if key not in DEST:
            check(len(raw) != len(target), 'review helper')
            print(hex(va), key if isinstance(key, str) else 'direct', 'different extents', len(raw), len(target))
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
    doc = dict(target=NODE, compiler=version, flags=FLAGS, source=sha(src), helper=sha(COMMON.read_bytes()),
               lock=sha(util.MANIFEST.with_name('Cargo.lock').read_bytes()),
               records=rows, control_raw=control[1].hex(), control_fields=control[2])
    for file, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print('PASS', NODE, 'two builds, restore collector and corruption controls')


if __name__ == '__main__':
    main()

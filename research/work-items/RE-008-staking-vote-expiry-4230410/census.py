"""RE-008 #3928. Bind the expiry predicate to both scans using ELF relocations."""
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
WINDOW_PREFIX = 'node115-staking-vote-expiry-4230410'
REL = 'research/work-items/RE-008-staking-vote-expiry-4230410'
FIRST, COLLECT, CHAIN = 0x4230410, 0x3d6e9d0, 0x3d3bb60
SIGNER, UNIT = 0x37c2600, 0x37c0a80
DEST = {FIRST: [SIGNER, UNIT], CHAIN: [SIGNER, UNIT], SIGNER: [0x37c6000]}
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Clto=thin', '-Csave-temps', '-Ccodegen-units=16',
         '-Cllvm-args=-threads=2', '-Cllvm-args=-import-instr-limit=100',
         '-Cllvm-args=-inline-threshold=225']


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    check(r['start'] == FIRST and r['end'] == 0x42306ea, 'extent')
    check(r['placed_sha256'] == r['target_sha256'] == bodies_sha, 'hash')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Pending vote expiry first-key predicate (0x4230410)', start=FIRST, end=r['end'],
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Full #115 FDE and rustc 1.95.0 section with two PLT32 placements',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def build(directory, deps, source):
    directory.mkdir()
    (directory/'probe.rs').write_bytes(source)
    jem, = sorted(deps.glob('libtikv_jemallocator-*.rlib'))
    subprocess.run(FLAGS + ['-L', 'dependency='+str(deps), '--extern',
                   'tikv_jemallocator='+str(jem), 'probe.rs', '-o', 'lib.so'], cwd=directory, check=True)
    out = {}
    for p in sorted(directory.glob('lib.probe.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info'].type != 'STT_FUNC' or not sym['st_size']:
                continue
            name = sym.name
            if not any(s in name for s in ('spec_from_iter_nested', '8call_mut17', '8try_fold17', '4step17')):
                continue
            sec = obj.get_section(sym['st_shndx'])
            check(not sym['st_value'] and sec.data_size == sym['st_size'] and name not in out, 'symbol')
            fields = []
            rel = obj.get_section_by_name('.rela'+sec.name)
            for r in rel.iter_relocations() if rel else ():
                ref = syms.get_symbol(r['r_info_sym'])
                callee = ref.name or obj.get_section(ref['st_shndx']).name.removeprefix('.text.')
                fields.append((r['r_offset'], r['r_info_type'], callee, r['r_addend']))
            out[name] = sec.data(), fields, util.unwind(obj, sym, syms)
    collector, = [s for s in out if 'spec_from_iter_nested' in s]
    first, = [f[2] for f in out[collector][1] if '8call_mut17' in f[2]]
    chain, = [s for s in out if 'chain..Chain' in s and '8try_fold17' in s]
    scans = [f[2] for f in out[first][1]]
    check(len(set(scans)) == 2 and all('map..Map' in s and '8try_fold17' in s for s in scans), 'scans')
    check(scans == [f[2] for f in out[chain][1]], 'later scan order')
    for s in scans:
        step, = [f[2] for f in out[s][1]]
        check('4step17' in step and out[step][0] == b'\xe9'+bytes(4) and
              '4next17' in out[step][1][0][2], 'tree wrapper')
    names = {FIRST: first, CHAIN: chain, SIGNER: scans[0], UNIT: scans[1], COLLECT: collector}
    return {va: (name, *out[name]) for va, name in names.items()}


def place(va, raw, fields, destinations):
    result = bytearray(raw)
    for (off, kind, _, add), dest in zip(fields, destinations, strict=True):
        check(kind == 4 and add == -4 and raw[off-1:off+4] == b'\xe8'+bytes(4), 'call field')
        struct.pack_into('<i', result, off, dest+add-va-off)
    return bytes(result)


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == NODE == util.NODE, 'target')
    elf = ELFFile(io.BytesIO(binary))
    text = elf.get_section_by_name('.text')
    frames = {f['start']: f for f in util.eh_frame_records(binary)[1]}

    def read(va, n):
        delta = va-text['sh_addr']
        check(0 <= delta <= text.data_size-n, 'text')
        start = text['sh_offset']+delta
        return binary[start:start+n]

    for site, dest in [(0x3c360f4, COLLECT), (0x3c361a5, 0x3689390), (0x3d6eaa3, FIRST),
                       (0x3d6ed05, CHAIN), (0x37c2713, 0x37c6000), (0x37c0ba3, 0x37cd3f0)]:
        check(dest in frames and read(site, 5) == b'\xe8'+struct.pack('<i', dest-site-5), 'edge')
    src = (HERE/'probe.rs').read_bytes()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), 'compiler')
    cache = Path('work/jem6').resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--manifest-path', util.MANIFEST,
                    '--target-dir', cache, '-p', 'tikv-jemallocator', '--release', '-j4'], check=True)
    deps = cache/'release/deps'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        primary = build(root/'first', deps, src)
        check(primary == build(root/'again', deps, src), 'double build')
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', 'probe.rs', '-o', 'tests'],
                       cwd=root/'first', check=True)
        subprocess.run(['./tests', '--test-threads=1'], cwd=root/'first', check=True)
        altered = src.replace(b'*t <= now', b'*t < now')
        check(altered != src, 'negative source')
        negative = build(root/'strict', deps, altered)
        check(negative[SIGNER][1] != primary[SIGNER][1], 'equality boundary')
        print('strict signer', len(negative[SIGNER][1]), sha(negative[SIGNER][1]))
    rows = []
    for va, (name, raw, fields, (cie, fde, lsda)) in primary.items():
        f = frames[va]
        target = read(va, f['end']-va)
        row = dict(**f, symbol=name, raw=raw.hex(), fields=fields, target_sha256=sha(target),
                   cie_hex=cie.hex(), fde_hex=fde.hex(), lsda_hex=lsda.hex())
        rows.append(row)
        if va not in DEST:
            check(len(raw) != len(target), 'review helper')
            print(hex(va), 'different extents', len(raw), len(target))
            continue
        placed = place(va, raw, fields, DEST[va])
        check(placed == target and placed != target[:-1] and placed != read(va+1, len(raw)), 'body')
        if va == FIRST:
            body = placed
        for i in range(len(raw)):
            bad = bytearray(placed)
            bad[i] ^= 1
            check(bad != target, 'corruption')
        for i, (off, kind, ref, add) in enumerate(fields):
            wrong = fields.copy()
            wrong[i] = (off, kind, ref, add+1)
            try:
                place(va, raw, wrong, DEST[va])
            except ValueError:
                pass
            else:
                raise ValueError('accepted addend')
            shifted = DEST[va].copy()
            shifted[i] += 1
            check(place(va, raw, fields, shifted) != target, 'shifted destination')
        if len(fields) == 2:
            check(place(va, raw, fields, DEST[va][::-1]) != target, 'swapped calls')
        eh = elf.get_section_by_name('.eh_frame')
        tc, tf = [util.record(binary, eh['sh_offset'] + f[k] - eh['sh_addr']) for k in ('cie', 'fde')]
        check(not lsda and f['lsda'] is None, 'LSDA')
        check(cie == tc and fde[12:].rstrip(bytes(1)) == tf[12:].rstrip(bytes(1)), 'CFI')
        row.update(target_cie=tc.hex(), target_fde=tf.hex(), destinations=DEST[va],
                   raw_equal=sum(x == y for x, y in zip(raw, target)), placed_sha256=sha(placed))
        print(hex(va), 'raw', row['raw_equal'], 'placed', len(placed), 'CFI equal')
    doc = dict(target=NODE, compiler=version, flags=FLAGS, source=sha(src), helper=sha(COMMON.read_bytes()),
               lock=sha(util.MANIFEST.with_name('Cargo.lock').read_bytes()), records=rows,
               strict_signer=negative[SIGNER][1].hex(), strict_fields=negative[SIGNER][2])
    for file, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print('PASS', NODE, 'two builds and expiry controls')


if __name__ == '__main__':
    main()

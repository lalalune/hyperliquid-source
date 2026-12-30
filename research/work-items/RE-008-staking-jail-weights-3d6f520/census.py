"""RE-008. Follow the relocation symbols of the jailing vote collector, including failed comparisons."""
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
         '-Coverflow-checks=yes', '-Ccodegen-units=5', '-Clto=thin', '-Csave-temps']
WINDOW_PREFIX = 'node115-staking-jail-weights-3d6f520'
REL = 'research/work-items/RE-008-staking-jail-weights-3d6f520'
COLLECT, STEP, SEARCH, GROW, DROP = 0x3d6f520, 0x3905a40, 0x4553fd0, 0x43bd910, 0x3d8ce70
MEMCMP, FREE, ERROR, PANIC = 0x64dfb50, 0x64df4a0, 0x64df498, 0x64df4c0
LOCATIONS = {0x646ebc0: (600, 48), 0x646ec38: (198, 39)}
FILE = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
SLOTS = {0x64df480: 0x6355830, ERROR: 0x141e264, FREE: 0x635de30,
         PANIC: 0x1680cab, 0x64df830: 0x1680c10}
GOT = {0x64df830: 'unwrap_failed', FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', MEMCMP: 'memcmp',
       ERROR: 'handle_error', 0x64df480: '_rjem_malloc'}
DIRECT = {STEP: 'dying_next', SEARCH: 'binary_search_by', GROW: 'do_reserve_and_handle',
          DROP: 'drop_in_place', 0x43bd550: 'finish_grow', 0x63f0a50: '_Unwind_Resume'}
MATCHES = {
    COLLECT: [STEP, MEMCMP, SEARCH, 0x64df480, STEP, MEMCMP, SEARCH, GROW, FREE,
              STEP, STEP, FREE, ERROR, DROP, PANIC, DROP, FREE, 0x63f0a50, PANIC],
    SEARCH: [MEMCMP] * 5,
    GROW: [ERROR, 0x43bd550, ERROR],
    DROP: [FREE, STEP],
}


def build_delta(records, bodies_sha, census_sha):
    row = records[0]
    check(row['frame']['start'] == COLLECT and row['frame']['end'] == 0x3d6fbdd, 'extent')
    check(row['placed_sha256'] == row['target_sha256'] == bodies_sha, 'body')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='Jailing vote time and weight collection (0x3d6f520)', start=COLLECT, end=0x3d6fbdd,
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Full #115 FDE and rustc 1.95.0 section with 19 PC-relative placements',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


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


def verify_data(binary):
    elf = ELFFile(io.BytesIO(binary))
    rel = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for va, dest in SLOTS.items():
        check((rel[va]['r_info_type'], rel[va]['r_addend']) == (8, dest), 'GOT slot')
    m = rel[MEMCMP]
    check(m['r_info_type'] == 6 and elf.get_section_by_name('.dynsym').get_symbol(m['r_info_sym']).name
          == 'memcmp', 'dynamic memcmp')
    for va, (line, col) in LOCATIONS.items():
        check((rel[va]['r_info_type'], rel[va]['r_addend']) == (8, 0x43a956), 'location relocation')
        for addr, value in [(va, struct.pack('<QQII', 0, len(FILE), line, col)), (0x43a956, FILE)]:
            sec, = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and
                    s['sh_addr'] <= addr <= s['sh_addr'] + s.data_size - len(value)]
            off = addr - sec['sh_addr'] + sec['sh_offset']
            check(binary[off:off+len(value)] == value, 'target location')


def verify_location(obj, syms, section, dest):
    data = obj.get_section_by_name(section)
    check(data.data() == struct.pack('<QQII', 0, len(FILE), *LOCATIONS[dest]), 'object location')
    r, = obj.get_section_by_name('.rela'+section).iter_relocations()
    check((r['r_info_type'], r['r_addend'], r['r_offset']) == (1, 0, 0), 'path relocation')
    path = obj.get_section(syms.get_symbol(r['r_info_sym'])['st_shndx'])
    check(path.data()[:len(FILE)] == FILE, 'object path')


def functions(directory, tree):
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
            if tree:
                if 'dying_next' not in sym.name or sym['st_size'] != 938:
                    continue
                locations = [name for _, kind, name, _ in fields if kind == 2]
                for name, dest in zip(locations, LOCATIONS, strict=True):
                    verify_location(obj, syms, name, dest)
            if sym['st_size'] in (1725, 938, 459, 142, 90) or 'spec_from_iter_nested' in sym.name:
                out.setdefault(sym.name, []).append((section.data(), fields, unwind(obj, sym, syms)))
    return out


def build(directory, deps, source, tree=False):
    directory.mkdir()
    (directory / 'base.rs').write_bytes(BASE.read_bytes())
    (directory / 'probe.rs').write_bytes(source)
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    flags = [f.replace('units=5', 'units=4') for f in FLAGS] if tree else FLAGS
    subprocess.run(flags + ['-L', 'dependency=' + str(deps), '--extern',
                   'tikv_jemallocator=' + str(jem), 'probe.rs', '-o', 'lib.so'], cwd=directory, check=True)
    return functions(directory, tree)


def place(va, body, fields, targets):
    result = bytearray(body)
    for (off, kind, name, addend), dest in zip(fields, targets, strict=True):
        check(addend == -4 and body[off:off+4] == bytes(4), 'RELA')
        check(kind == (9 if dest in GOT else 2 if dest in LOCATIONS else 4), 'relocation kind')
        if dest in LOCATIONS:
            check(name.startswith('.data.rel.ro.'), 'location symbol')
        elif dest in GOT:
            check(GOT[dest] in name, 'GOT symbol')
        else:
            check(dest in DIRECT and DIRECT[dest] in name, 'direct symbol')
        struct.pack_into('<i', result, off, dest + addend - va - off)
    return bytes(result)


def compare(obj, binary, tree=None):
    section = ELFFile(io.BytesIO(binary)).get_section_by_name('.text')
    frames = {f['start']: f for f in eh_frame_records(binary)[1]}

    def at(va, n):
        delta = va - section['sh_addr']
        check(0 <= delta <= section.data_size - n, 'text')
        start = section['sh_offset'] + delta
        return binary[start:start+n]

    check(frames[0x3c3c260]['end'] == 0x3c3cfb1, 'caller')
    check(at(0x3c3c890, 5) == b'\xe8' + struct.pack('<i', COLLECT - 0x3c3c895), 'collector edge')
    if tree:
        symbols = {STEP: next(iter(obj))}
        check(len(obj) == 1, 'tree step symbol')
        scope = [STEP]
    else:
        name, = [n for n in obj if 'spec_from_iter_nested' in n]
        (_, fields, _), = obj[name]
        symbols = {COLLECT: name}
        for (_, _, callee, _), dest in zip(fields, MATCHES[COLLECT], strict=True):
            check(symbols.setdefault(dest, callee) == callee, 'inconsistent callee')
        scope = [*MATCHES, STEP]
    rows = []
    for va in scope:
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
        if va == STEP and not tree:
            check(len(raw) == n == 938, 'tree step extent')
            mask = {i for off, kind, _, add in rel for i in range(off,off+4)
                    if kind in (4,9,2) and add == -4}
            row['outside_rela_differences'] = [i for i in range(n) if raw[i] != target[i] and i not in mask]
            check(len(row['outside_rela_differences']) == 769, 'tree step drift')
        else:
            check(cfi_equal and lsda == target_lsda, 'unwind '+hex(va))
            check(len(raw) == n, 'extent')
            destinations = MATCHES.get(va, [FREE]*4 + [0x646ebc0, 0x64df830, 0x646ec38, 0x64df830])
            placed = place(va, raw, rel, destinations)
            check(placed == target, 'placed comparison')
            if va == DROP:
                check(rel[-1][2] == symbols[STEP], 'shared tree iterator')
            if va in (COLLECT, STEP):
                collector = placed
            row.update(placed_sha256=sha(placed), destinations=destinations, placed_equal=n,
                       raw_equal=sum(a == b for a, b in zip(raw, target)))
            check(placed != at(va+1, n) and placed != target[:-1], 'boundary control')
            for index, (off, kind, name, addend) in enumerate(rel):
                wrong = destinations.copy()
                wrong[index] += 1
                try:
                    trial = place(va, raw, rel, wrong)
                except ValueError:
                    pass
                else:
                    check(trial != target, 'wrong destination')
                for field in [(off, kind, name, 0), (off, 1, name, addend), (off, kind, '', addend)]:
                    altered = rel.copy()
                    altered[index] = field
                    try:
                        place(va, raw, altered, destinations)
                    except ValueError:
                        continue
                    raise ValueError('bad RELA accepted')
                opcode = b'\xff\x15' if kind == 9 else b'\xe8'
                if va == STEP and kind == 2:
                    opcode = bytes.fromhex('488d3d')
                if va == STEP and off in (0xe5, 0x1f3):
                    opcode = bytes.fromhex('488b1d')
                if (va, off) == (SEARCH, 0xb4):
                    opcode = bytes.fromhex('488b2d')  # memcmp slot load
                if (va, off) == (DROP, 0x2b):
                    opcode = bytes.fromhex('ff25')  # deallocation tail jump
                check(target[off-len(opcode):off] == opcode, 'edge opcode')
                bad = bytearray(placed)
                struct.pack_into('<i', bad, off, struct.unpack_from('<i', placed, off)[0]+1)
                check(bad != target, 'wrong destination')
            for i in range(n):
                bad = bytearray(placed)
                bad[i] ^= 1
                check(bad != target, 'corruption')
        rows.append(row)
    return rows, collector


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == NODE, 'digest')
    verify_data(binary)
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
        rows, body = compare(first, binary)
        check((rows, body) == compare(build(root/'second', deps, source), binary), 'two builds')
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', 'probe.rs', '-o', 'tests'],
                       cwd=root/'first', check=True)
        subprocess.run(['./tests', '--test-threads=1'], cwd=root/'first', check=True)
        peer = compare(build(root/'peer', deps, source, True), binary, True)
        check(peer == compare(build(root/'repeat', deps, source, True), binary, True), 'two peer builds')
        print('four-unit tree step raw/placed', peer[0][0]['raw_equal'], len(peer[1]))
        alt = source.replace(b'std::num::NonZeroI32, u32, u32', b'i32, u32, u32')
        check(alt != source, 'control source')
        control = build(root/'control', deps, alt)
        (other, _, _), = [v[0] for n, v in control.items() if 'spec_from_iter_nested' in n]
        check(len(other) != len(body), 'zero-valid date control')
    print('zero-valid date control bytes', len(other))
    for row in rows:
        print(hex(row['frame']['start']), 'object/target', row['object_length'], row['target_length'],
              'raw/placed equal', row.get('raw_equal'), row.get('placed_equal'))
    result = dict(node=NODE, rustc=version, flags=FLAGS, probe_sha256=sha(source),
                  base_sha256=sha(BASE.read_bytes()), lock_sha256=sha(MANIFEST.with_name('Cargo.lock').read_bytes()),
                  slots=SLOTS, locations=LOCATIONS, tree_four_units=peer[0],
                  control_sha256=sha(other), control_length=len(other), records=rows)
    record = HERE / 'census.json'
    bodies = HERE / 'bodies.bin'
    data = json.dumps(result, indent=2) + '\n'
    if sys.argv[1:] == ['--write']:
        record.write_text(data, encoding="utf-8")
        bodies.write_bytes(body)
    check(bodies.read_bytes() == body, 'placed body')
    check(record.read_text(encoding="utf-8") == data, 'records changed')
    print('PASS', NODE, 'two builds, edge and corruption controls, date niche control')


if __name__ == '__main__':
    main()

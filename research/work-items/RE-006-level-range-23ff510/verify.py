"""Rebuild and place the lower book level view and priority range iterator."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
LEVEL, RANGE = 0x23ff510, 0x262dc90
SOURCES = {
    LEVEL: HERE.parent / 'RE-006-node115-orderbook-ws-thinlto/harness',
    RANGE: HERE.parent / 'RE-006-node115-priority-range/crate',
}
PREFIX = 'node115-re006-level-range-'
TARGET = 'artifacts/node/115/hl-node'


def load(name):
    path = HERE.parent / name / 'verify.py'
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


v = load('RE-006-node115-whole-orderbook-proof')
check, sha = v.check, v.digest


def read_object(elf, va):
    for rel in elf.iter_sections():
        if not rel.name.startswith('.rela.text.'):
            continue
        name = rel.name[len('.rela.text.'):]
        if va == LEVEL and '5level5Level4view' not in name:
            continue
        if va == RANGE and not ('mymap..Range' in name and '4next' in name):
            continue
        symbols = elf.get_section(rel['sh_link'])
        body = elf.get_section(rel['sh_info']).data()
        fields = []
        for r in rel.iter_relocations():
            sym = symbols.get_symbol(r['r_info_sym'])
            sec = elf.get_section(sym['st_shndx']) if isinstance(sym['st_shndx'], int) else None
            fields.append((r['r_offset'], r['r_info_type'], r['r_addend'],
                           sym.name or sec.name,
                           sec.data()[sym['st_value']:sym['st_value']+24].hex()
                           if sec and r['r_info_type'] == 2 else None))
        refs = elf.get_section_by_name('.rela.eh_frame')
        syms = elf.get_section(refs['sh_link'])
        frame = elf.get_section(refs['sh_info']).data()
        addrs = {}
        for r in refs.iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            if r['r_info_type'] == 2 and r['r_addend'] == 0:
                addrs[sym['st_shndx']] = r['r_offset']
        off = addrs[rel['sh_info']] - 8
        exc = '.gcc_except_table.' + name
        check(addrs[elf.get_section_index(exc)] == off + 17, 'LSDA field')
        cie = off + 4 - word(frame, off + 4)
        yield (name, body, fields, record(frame, cie), record(frame, off),
               elf.get_section_by_name(exc).data())


def word(b, k):
    return struct.unpack_from('<i', b, k)[0]


def record(b, k):
    return b[k:k+4+word(b, k)]


def build(va, out):
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO_PROFILE')}
    env.update(CARGO_TARGET_DIR=str(out), CARGO_BUILD_JOBS='4', CARGO_NET_OFFLINE='true')
    cmd = ['cargo', '+1.95.0']
    if va == LEVEL:
        env['RUSTFLAGS'] = '-C save-temps'
        cmd += ['build', '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked']
        pattern = 'x86_64-unknown-linux-gnu/release/deps/hl_re006_ob_bin-*.hl_re006_ob_book-*.rcgu.o'
    else:
        cmd += ['rustc', '--bin', 'map-probe', '--release', '--offline', '--locked',
                '--', '--emit=obj,link', '-C', 'save-temps']
        pattern = 'release/deps/map_probe-*.foundation_map_replay-*.rcgu.o'
    subprocess.run(cmd, cwd=SOURCES[va], env=env, check=True)
    results = []
    for file in out.glob(pattern):
        with file.open('rb') as stream:
            results.extend(read_object(v.ELFFile(stream), va))
    result, = results
    if va == RANGE:
        # The two location records are defined in a different codegen unit.
        for k, (offset, kind, add, name, _) in enumerate(result[2]):
            if kind != 2:
                continue
            records = []
            for file in out.glob(pattern):
                with file.open('rb') as stream:
                    elf = v.ELFFile(stream)
                    for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                        if isinstance(sym['st_shndx'], int):
                            data = elf.get_section(sym['st_shndx']).data()
                            records.append(data[sym['st_value']:sym['st_value']+24])
            data, = records
            result[2][k] = offset, kind, add, name, data.hex()
    return result


def instructions(va):
    return v.decode(va, v.data('.text', va, v.fde(va)[0]))


def pc_target(ins):
    check(ins.disp_size == 4 and 'rip' in ins.op_str, 'RIP-relative reference')
    return ins.address + ins.size + ins.disp


def location(anchor, site, expected_file, line, col):
    i = instructions(anchor)[site]
    check(i.mnemonic == 'lea', 'location xref')
    addr = pc_target(i)
    data = v.data('.data.rel.ro', addr, 24)
    n, row, column = struct.unpack_from('<QII', data, 8)
    check((row, column) == (line, col), 'location coordinates')
    path = v.data('.rodata', relative[addr], n).decode()
    check(path == expected_file, 'location file')
    print(f'{anchor:#x}+{site:#x} -> {addr:#x} -> {path}:{row}:{column}')
    return addr, data


def bind(va, raw, fields):
    twin = 0x518f040 if va == LEVEL else 0x4e188f0
    v.registered(twin, 'orderbook')
    if va in v.windows:
        v.registered(va, 'orderbook')
    ref = instructions(twin)
    if va == LEVEL:
        v.registered(0x23cd2d0, 'orderbook')
        loc = location(0x23cd2d0, 0xac, 'l1/src/qtys/mod.rs', 831, 1)
        locations = {0x145: loc, 0x172: loc}
    else:
        path = ('/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'
                'alloc/src/collections/btree/navigate.rs')
        locations = {0x194: location(0x262dae0, 0x192, path, 79, 47),
                     0x1a3: location(0x262dae0, 0x1a1, path, 78, 53)}
    functions = {'grow_one': 0x5962380, 'bug_log': 0x4524e40,
                 '_rjem_sdallocx': 0x635de30, 'unwrap_failed': 0x1680c10}
    check(len(fields) == (7 if va == LEVEL else 4), 'field count')
    placed, bindings = bytearray(raw), []
    for k, kind, a, symbol, payload in fields:
        check(a == -4 and raw[k:k+4] == bytes(4), 'addend')
        if kind == 2:
            dest, target = locations[k]
            if va == RANGE:
                check(bytes.fromhex(payload)[8:] == target[8:], 'panic record')
        elif kind == 9:
            helper, = [val for key, val in functions.items() if key in symbol]
            v.registered(helper, 'foundation')
            dest = pc_target(ref[k-2])
            check(v.slots[dest] == helper, 'GOT target')
        else:
            check(kind == 4 and symbol == '_Unwind_Resume', 'PLT32')
            dest = v.resume
        struct.pack_into('<i', placed, k, dest+a-va-k)
        bindings.append(dest)
        print(f'+{k:#x} type={kind} -> {dest:#x}')
    return bytes(placed), bindings


def unwind(va, cie, frame, lsda):
    addr = v.index[va]
    size = word(v.data('.eh_frame', addr, 4), 0) + 4
    f = v.data('.eh_frame', addr, size)
    c = addr + 4 - word(f, 4)
    tc = v.data('.eh_frame', c, len(cie))
    check(tc[:19]+tc[23:] == cie[:19]+cie[23:], 'CIE')
    personality = relative[c + 19 + word(tc, 19)]
    check(frame[12:17] == f[12:17] and frame[21:size] == f[21:]
          and frame[size:] == bytes(4 if va == LEVEL else 0), 'CFI')
    table = v.fde(va)[1]
    check(v.data('.gcc_except_table', table, len(lsda)) == lsda, 'LSDA')
    print(f'FDE={addr:#x} CIE={c:#x} personality={personality:#x}',
          f'padding delta={len(frame)-size} LSDA={table:#x}', v.pads(table))


def compare(va, placed):
    check(v.fde(va)[0] == len(placed), 'extent')
    check(v.data('.text', va, len(placed)) == placed, 'placed bytes')


def verify(va, obj):
    name, raw, fields, cie, frame, lsda = obj
    placed, bindings = bind(va, raw, fields)
    compare(va, placed)
    unwind(va, cie, frame, lsda)
    ins = v.decode(va, placed)
    reached = v.reachable(va, ins, [0, v.pads(v.fde(va)[1])[0][2]])
    check(all(k in reached or i.mnemonic == 'nop' for k, i in ins.items()), 'CFG')
    if va == LEVEL:
        callers = [(0x22e6180, 0xed), (0x22e8390, 0x851), (0x22e8390, 0xa05),
                   (0x22e8390, 0xfcf)]
        v.expect(ins, 0x70, 'imul rax, r14, 0x110')
        v.expect(ins, 0xca, 'jb 0x23ff64a')
        v.expect(ins, 0x119, 'jb 0x23ff67d')
    else:
        callers = [(0x23ebea0, 0x2acc), (0x23f0a80, 0x2fa2)]
        v.expect(ins, 0x40, 'lea rdx, [rax + 0x18]')
        v.expect(ins, 0x47, 'lea rdx, [rax + 0x10]')
    for caller, site in callers:
        code = instructions(caller)
        v.expect(code, site, f'call {va:#x}')
        if va == LEVEL:
            check(site in v.reachable(caller, code, [0]), 'caller reachability')
        else:
            v.expect(code, site-13, 'call 0x2dbd590')
        print(f'{caller:#x}+{site:#x} -> {va:#x}')
    diff = [k for k, (a, b) in enumerate(zip(raw, placed)) if a != b]
    print('object', sha(raw), 'diff', diff, 'placed', sha(placed), len(placed), 'bytes equal')
    v.reject('extent', lambda: compare(va, placed[:-1]))
    v.reject('LSDA', lambda: unwind(va, cie, frame, bytes(len(lsda))))
    for k in ([0x73, 0xca, 0x119] if va == LEVEL else [0x43, 0x4a]) + [r[0] for r in fields]:
        bad = bytearray(placed)
        bad[k] ^= 1
        print(f'flip +{k:#x}')
        v.reject('placed bytes', lambda: compare(va, bad))
    return placed, dict(symbol=name, raw=raw.hex(), relocations=fields, destinations=bindings,
                        differences=diff, cie=cie.hex(), frame=frame.hex(), lsda=lsda.hex())


def replay(rebuild):
    global relative
    v.image = (ROOT / TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    v.windows = {r['start']: r for r in json.loads(
        (ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    blob, windows, results = bytearray(), [], []
    if not rebuild:
        stored = json.loads((HERE / 'windows.json').read_bytes())['objects']
    with (ROOT / TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        relative = {s: a for s, i, a in struct.iter_unpack('<QQq', v.section('.rela.dyn').data())
                    if i == 8}
        for va, label in [(LEVEL, 'Per-user price level view'), (RANGE, 'Priority range next')]:
            if rebuild:
                with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
                    obj = build(va, Path(tmp) / 'first')
                    check(obj == build(va, Path(tmp) / 'second'), 'double build')
                print(f'{va:#x} double build equal')
            else:
                row = stored[len(results)]
                obj = (row['symbol'], bytes.fromhex(row['raw']), row['relocations'],
                       *[bytes.fromhex(row[key]) for key in ('cie', 'frame', 'lsda')])
                print(f'{va:#x} stored object replay')
            placed, result = verify(va, obj)
            result['inputs'] = {str(f.relative_to(ROOT)): sha(f.read_bytes())
                                for f in sorted(SOURCES[va].rglob('*'))
                                if f.suffix in ('.rs', '.toml', '.lock') and 'target' not in f.parts}
            results.append(result)
            windows.append(dict(id=PREFIX+f'{va:x}', component='orderbook', target='node115',
                                label=label, start=va, end=va+len(placed), target_body_sha256=sha(placed),
                                source_kind='first-party clean-room rebuild',
                                boundary_basis='Complete node #115 FDE, calls, location xrefs and LSDA',
                                source=dict(path=REL+'/bodies.bin', encoding='binary',
                                            offset=len(blob), body_sha256=sha(placed)),
                                evidence=REL+'/windows.json', relocations=None))
            blob.extend(placed)
    doc = dict(target=dict(path=TARGET, sha256=v.SHA), windows=windows, objects=results)
    return {'bodies.bin': blob, 'windows.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in replay(args.rebuild or args.write).items():
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)

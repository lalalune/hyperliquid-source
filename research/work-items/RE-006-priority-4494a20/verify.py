"""MIT. RE-006. Static ThinLTO priority encoder comparison for node #115."""
import argparse
import importlib.util
import json
import os
import shutil
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-006-priority-4494a20'
PREFIX = 'node115-re006-priority-4494a20-'
spec = importlib.util.spec_from_file_location('level', PACKETS / 'RE-006-level-conversion-2343820/verify.py')
level = importlib.util.module_from_spec(spec)
spec.loader.exec_module(level)
v, check, sha = level.v, level.check, level.sha

HARNESS = PACKETS / 'RE-002-node115-trading-state-encoders/harness'
KEY, ROW, UINT, GROW, TIME = 0x4494a20, 0x4496990, 0x3d51450, 0x43bd910, 0x41b0e20
TRIPLE = 'x86_64-unknown-linux-gnu'
OLD = 'PriorityDequeEntry { pub t: Time,'
NEW = 'PriorityDequeEntry { pub t: InnerTime,'


def build(control=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        d = Path(tmp) / 'probe'
        src = d / 'harness'
        shutil.copytree(HARNESS, src)
        manifest = src / 'Cargo.toml'
        manifest.write_text(manifest.read_text().replace('path = "../../RE-', 'path = "../../../../research/work-items/RE-'))
        book = src / 'l/src/book.rs'
        check(book.read_text().count(OLD) == 1, 'time input')
        if not control:
            book.write_text(book.read_text().replace(OLD, NEW))
        target = d / 'out'
        env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                   RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                        '--jobs', '2', '--target', TRIPLE, '--manifest-path', str(manifest),
                        '-p', 'trading_state_encoders', '--bin', 'trading_state_encoders_one'],
                       check=True, env=env)
        return extract(target, control)


def extract(target, control=False):
    found = {}
    for path in sorted((target / TRIPLE / 'release/deps').glob('trading_state_encoders_one-*.o')):
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
            f.seek(0)
            elf = v.ELFFile(f)
            for j, s in enumerate(elf.iter_sections()):
                if not s.name.startswith('.text.') or '..book..Priority' not in s.name:
                    continue
                if 'PriorityKey$GT$9serialize' in s.name and s.data_size == 462:
                    role = 'key'
                elif 'PriorityDequeEntry$GT$9serialize' in s.name and s.data_size == (481 if control else 474):
                    role = 'row'
                else:
                    continue
                refs = elf.get_section_by_name('.rela' + s.name)
                syms = elf.get_section(refs['sh_link'])
                fields = [[r['r_offset'], r['r_info_type'], r['r_addend'], syms.get_symbol(r['r_info_sym']).name]
                          for r in refs.iter_relocations()]
                refs = elf.get_section_by_name('.rela.eh_frame')
                syms = elf.get_section(refs['sh_link'])
                frames = elf.get_section(refs['sh_info']).data()
                off, = [r['r_offset'] for r in refs.iter_relocations() if r['r_info_type'] == 2 and
                        not r['r_addend'] and syms.get_symbol(r['r_info_sym'])['st_shndx'] == j]
                cie = off - 4 - level.word(frames, off - 4)
                obj = dict(symbol=s.name[6:], body=s.data().hex(), fields=fields, lsda='',
                           cie=level.record(frames, cie).hex(), frame=level.record(frames, off-8).hex())
                found.setdefault(role, []).append(obj)
    check(len(found['key']) == 1 and len(found['row']) == 2, 'specializations')
    found['row'].sort(key=lambda x: x['symbol'])
    if not control:
        found['helpers'] = helpers(target, found)
    return found


def helpers(target, found):
    names = {f[3] for group in found.values() for obj in group for f in obj['fields']}
    names.remove(found['key'][0]['symbol'])
    result = {}
    for path in sorted((target / TRIPLE / 'release/deps').glob('trading_state_encoders_one-*.o')):
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
            f.seek(0)
            elf = v.ELFFile(f)
            symbols = elf.get_section_by_name('.symtab')
            for s in symbols.iter_symbols():
                if s.name not in names or not isinstance(s['st_shndx'], int):
                    continue
                section = elf.get_section(s['st_shndx'])
                rel = elf.get_section_by_name('.rela' + section.name)
                check(s['st_value'] == 0 and s['st_size'] == section.data_size, 'helper extent')
                fields = [[r['r_offset'], r['r_info_type'], r['r_addend']] for r in rel.iter_relocations()]
                check(s.name not in result, 'duplicate helper')
                result[s.name] = dict(body=section.data().hex(), fields=fields)
    check(len(names) == 4 and names == result.keys(), 'direct helpers')
    return dict(sorted(result.items()))


def compare_helpers(items):
    for name, item in items.items():
        addr = TIME if 'collect_str' in name else GROW if 'do_reserve_and_handle' in name else UINT
        raw = bytes.fromhex(item['body'])
        target = v.data('.text', addr, v.fde(addr)[0])
        if addr == UINT:
            check((len(raw), len(target)) == (926, 901), 'writer extent')
            print(hex(addr), 'write_uint extent mismatch 926 vs 901')
            continue
        check(len(raw) == len(target), 'helper size')
        skip = set()
        for off, kind, add in item['fields']:
            check(kind in (2, 4, 9) and raw[off:off+4] == bytes(4), 'helper relocation')
            skip.update(range(off, off+4))
        check(all(i in skip or a == b for i, (a, b) in enumerate(zip(raw, target))), 'helper text')
        print(hex(addr), name[-23:], len(raw), 'equal outside', len(skip), 'relocation bytes')


def bind(va, obj, key):
    body = bytearray.fromhex(obj['body'])
    links = []
    for k, kind, add, name in obj['fields']:
        check(kind == 4 and add == -4 and body[k-1:k+4] == b'\xe8\0\0\0\0', 'PLT32')
        if '7reserve21do_reserve_and_handle' in name:
            dest = GROW
        elif '6encode4uint10write_uint' in name:
            dest = UINT
        elif 'Serializer11collect_str' in name:
            dest = TIME
        else:
            check(name == key['symbol'], 'nested priority key')
            dest = KEY
        struct.pack_into('<i', body, k, dest + add - (va+k))
        links.append([k, dest])
    check([d for _, d in links] == ([UINT, UINT] if va == KEY else [TIME, KEY]) + [GROW]*5, 'callee order')
    return bytes(body), links


def route():
    for va, sites in [(0x450b260, [0x52, 0xa1, 0xdc, 0x116, 0x18c, 0x1c3]),
                      (0x450bff0, [0x116, 0x1c3])]:
        v.registered(va, 'foundation')
        ins = level.code(va)
        reached = v.reachable(va, ins, [0])
        v.expect(ins, 0x43, 'add rbp, 0x20')
        v.expect(ins, 0x93, 'add rbp, 0x20')
        for k in sites:
            v.expect(ins, k, f'call {ROW:#x}')
            check(k in reached, 'iterator edge')
        print(hex(va), 'stride 32 ->', hex(ROW), 'at', [hex(k) for k in sites])
    v.registered(0x41bb380, 'foundation')
    v.expect(level.code(0x41bb380), 0xc6, f'call {KEY:#x}')
    print('tuple 0x41bb380+0xc6 ->', hex(KEY))
    for va, sites in [(KEY, [(0x68, 0x72), (0xc5, 0x6f)]), (ROW, [(0x6e, 0x74), (0xd7, 0x6b)])]:
        ins = level.code(va)
        check(len(v.reachable(va, ins, [0])) == len(ins), 'CFG')
        for k, byte in sites:
            v.expect(ins, k, f'mov byte ptr [rcx + rsi], {byte:#x}')
    v.expect(level.code(KEY), 0x7d, 'mov edx, dword ptr [r15 + 8]')
    v.expect(level.code(KEY), 0xd0, 'mov rdx, qword ptr [r15]')
    v.expect(level.code(ROW), 0x43, 'lea r13, [r15 + 0x10]')
    v.expect(level.code(ROW), 0xeb, f'call {KEY:#x}')


def replay(objects):
    v.image = (ROOT/level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    v.windows = {r['start']: r for r in json.loads((ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    blob, windows, records = bytearray(), [], []
    with (ROOT/level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        for addr, owner in [(TIME, 'dex-registry'), (GROW, 'foundation'), (UINT, 'foundation')]:
            v.registered(addr, owner)
            print(hex(addr), v.windows[addr]['id'], v.fde(addr)[0])
        compare_helpers(objects["helpers"])
        route()
        key, = objects['key']
        first, second = objects['row']
        check(bind(ROW, first, key) == bind(ROW, second, key), 'row variants')
        level.unwind(ROW, second)
        for va, obj, label in [(KEY, key, 'PriorityKey'), (ROW, first, 'PriorityDequeEntry')]:
            body, links = bind(va, obj, key)
            captured = level.compare(va, body, [])
            level.unwind(va, obj)
            diff = [k for k, (x, y) in enumerate(zip(bytes.fromhex(obj['body']), captured)) if x != y]
            print(f'{va:#x}..{va+len(body):#x}', label, sha(body), 'zero differences')
            print('bindings', [[hex(x) for x in row] for row in links], 'unlinked differences', diff)
            records.append(dict(start=va, bindings=links, fde=v.index[va], unlinked_differences=diff))
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            for k in [x[0] for x in links] + ([0x28, 0x6b, 0x80, 0xc8] if va == KEY else [0x2a, 0x46, 0x71, 0xda]):
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            frame = bytearray.fromhex(obj['frame'])
            frame[17] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
            # The exact-copy shard already owns the key. Retain both compiled
            # bodies and all bindings but register only the deque entry.
            if va == KEY:
                blob.extend(body)
                continue
            windows.append(dict(id=PREFIX+f'{va:x}', component='orderbook', target='node115', start=va,
                                end=va+len(body), label=f'{label} MessagePack encoder ({va:#x})',
                                target_body_sha256=sha(captured), source_kind='first-party clean-room rebuild',
                                boundary_basis='Complete #115 FDE, priority fields, iterator callers, compiled CFI',
                                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(body)),
                                evidence=REL+'/windows.json', relocations=None))
            blob.extend(body)
        bad = bytearray(body)
        struct.pack_into('<i', bad, 0xec, 0x23ff710 - ROW - 0xf0)
        print('swap key to 0x23ff710', end=' ')
        v.reject('text', lambda: level.compare(ROW, bad, []))
    inputs = {str(p.relative_to(HARNESS)): sha(p.read_bytes()) for p in sorted(HARNESS.rglob('*'))
              if p.suffix in ('.toml', '.lock', '.rs')}
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs=inputs, units=16,
                  objects=objects, records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': blob}


def register():
    # The shared registrar requires an exact serialization round trip.
    # 3059dbfeea uses an indented index alongside compact shards.
    path = PACKETS / 'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, PREFIX
    compact = reg.dump
    if (ROOT / 'research/byte-windows.json').read_text().startswith('{\n  "'):
        def dump(doc, newline, asc):
            if 'evidence_sha256' in doc:
                return json.dumps(doc, indent=2, ensure_ascii=asc, sort_keys=True) + ('\n' if newline else '')
            return compact(doc, newline, asc)
        reg.dump = dump
    reg.main()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        objects = build()
        check(objects == build(), 'double build')
        check(all(len(bytes.fromhex(x['body'])) == 481 for x in build(True)['row']), 'wrapper control')
        print('double build equal, Time control 481 B instead of 474')
    else:
        objects = json.loads((HERE/'windows.json').read_bytes())['objects']
    for name, data in replay(objects).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        register()

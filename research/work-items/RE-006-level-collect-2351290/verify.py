"""MIT. RE-006 level promotion collector. Static node and Rust object comparison."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-006-level-collect-2351290'
PREFIX = 'node115-re006-level-collect-'
PAIR = [(0x23aee20, 0x2351290), (0x23b41d0, 0x2347e70)]


def load(packet, name):
    spec = importlib.util.spec_from_file_location(name, PACKETS / packet / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


level = load('RE-006-level-conversion-2343820', 'verify')
ring = load('RE-002-node115-alloc-ring-row-units', 'rebuild')
v, check, sha = level.v, level.check, level.sha


def build(units):
    os.environ['CARGO_BUILD_JOBS'] = '1'
    layout = dict(name='rows', key='i64', value='O<16>', units=units)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        ring.build(Path(tmp), [layout])
        out = Path(tmp) / 'rows'
        (name, raw, links, table), = ring.converted(out)
        if units != 3:
            return len(raw)
        hits = []
        for path in out.glob('*.o'):
            with path.open('rb') as file:
                elf = v.ELFFile(file)
                for idx, sec in enumerate(elf.iter_sections()):
                    if not sec.name.startswith('.text.') or ring.portable(sec.name[6:]) != name:
                        continue
                    check(sec.data() == raw, 'untouched RELA body')
                    refs = elf.get_section_by_name('.rela.eh_frame')
                    syms = elf.get_section(refs['sh_link'])
                    positions = {syms.get_symbol(r['r_info_sym'])['st_shndx']: r['r_offset']
                                 for r in refs.iter_relocations()
                                 if r['r_info_type'] == 2 and r['r_addend'] == 0}
                    off = positions[idx]
                    exc = elf.get_section_index('.gcc_except_table.' + sec.name[6:])
                    check(positions[exc] == off + 9, 'LSDA relocation')
                    frames = elf.get_section(refs['sh_info']).data()
                    cie = off - 4 - level.word(frames, off - 4)
                    hits.append(dict(symbol=name, body=raw.hex(), fields=links, lsda=table.hex(),
                                     frame=level.record(frames, off - 8).hex(),
                                     cie=level.record(frames, cie).hex()))
        result, = hits
        return result


def imported_copy():
    syms = v.section('.dynsym')
    slot, = [a for a, info, add in struct.iter_unpack('<QQq', v.section('.rela.dyn').data())
             if info & 0xffffffff == 6 and not add and syms.get_symbol(info >> 32).name == 'memcpy']
    return slot


def bind(va, obj):
    raw = bytes.fromhex(obj['body'])
    body = bytearray(raw)
    links = []
    copy = imported_copy()
    for field in obj['fields']:
        k, kind, add, name = (field[x] for x in ('offset', 'kind', 'addend', 'symbol'))
        check(raw[k:k+4] == bytes(4) and add == -4, 'RELA field')
        if kind == 9:
            if name == 'memcpy':
                slot, dest = copy, None
            else:
                dest, = [a for suffix, a in ring.DESTINATIONS.items() if name.endswith(suffix)]
                slot, = [s for s, target in v.slots.items() if target == dest]
        else:
            check(kind == 4 and raw[k-1] == 0xe8, 'PLT32 call')
            if name == '_Unwind_Resume':
                dest = v.resume
            elif '8VecDeque' in name and '4Drop4drop' in name:
                dest = 0x24fa0d0
            else:
                check('13drop_in_place' in name and '3vec3Vec' in name, 'vector cleanup')
                dest = 0x2302fb0
            slot = dest
        if dest not in (v.resume, None):
            v.registered(dest, 'foundation')
        struct.pack_into('<i', body, k, slot + add - (va + k))
        links.append([k, slot, dest])
    check(len(links) == 17 and sum(s == copy for _, s, _ in links) == 3, 'link count')
    return bytes(body), links


def replay(obj):
    v.image = (ROOT / level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    catalogue = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())
    v.windows = {w['start']: w for w in catalogue['windows']}
    raw = bytes.fromhex(obj['body'])
    print('unlinked', len(raw), sha(raw))
    records, windows, blob = [], [], bytearray()
    with (ROOT / level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        for row, (caller, va) in zip(level.PATHS, PAIR, strict=True):
            level.route(row)
            check(row[4] == caller, 'entry link')
            v.registered(caller, 'orderbook')
            v.expect(level.code(caller), 0x2c, f'call {va:#x}')
            body, links = bind(va, obj)
            captured = level.compare(va, body, [])
            level.unwind(va, obj)
            print(f'{caller:#x}+0x2c -> {va:#x}..{va+len(body):#x}', sha(body), 'zero differences')
            print('bindings', [[hex(k), hex(s), hex(d) if d else 'memcpy'] for k, s, d in links])
            ins = level.code(va)
            for k, text in [(0x11, 'mov rbx, qword ptr [rsi + 0x18]'),
                            (0x20, f'movabs rax, {((1<<63)-1)//136:#x}'),
                            (0x2d, f'jbe {va+0x39:#x}'), (0x5f, 'mov r14d, 8'),
                            (0x138, 'mov edx, 0x88'), (0x13d, 'call r12'),
                            (0x254, 'call r15'), (0x2ae, 'call r15')]:
                v.expect(ins, k, text)
            limit = ins[0x20].operands[1].imm
            stride = ins[0x138].operands[1].imm
            for count in (0, 1, 64, limit, limit+1):
                check((count <= limit) == (count*stride < 1 << 63), 'size boundary')
                print('rows', count, 'bytes', count*stride, 'fits', count <= limit)
            diff = [i for i, (x, y) in enumerate(zip(raw, captured)) if x != y]
            print('unlinked differences', diff)
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            for k in [0x22, 0x2d, 0x61, 0x139, 0x2aa] + [x[0] for x in links]:
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            v.reject('LSDA', lambda: level.unwind(va, dict(obj, lsda='00' + obj['lsda'][2:])))
            frame = bytearray.fromhex(obj['frame'])
            frame[21] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
            records.append(dict(start=va, caller=caller, bindings=links, unlinked_differences=diff))
            windows.append(dict(id=PREFIX+f'{va:x}', component='orderbook', dependency='rust-alloc',
                                target='node115', start=va, end=va+len(body),
                                label=f'Orderbook level promotion ring-to-vector collector ({va:#x})',
                                target_body_sha256=sha(captured), source_kind='sysroot-crate rebuild',
                                boundary_basis='Complete #115 FDE, Rust 1.95.0 SpecFromIter, promotion caller, CFI and LSDA',
                                source=dict(path=REL+'/bodies.bin', encoding='binary',
                                            offset=len(blob), body_sha256=sha(body)),
                                evidence=REL+'/windows.json', relocations=None))
            blob.extend(body)
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
              (ring.HERE/'probe.rs', ROOT/'src/node115-base/src/l1_map.rs')}
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs=inputs, flags=ring.FLAGS, object=obj,
                  records=records, windows=windows)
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
    args = parser.parse_args()
    check(build(2) == 904, 'two-unit negative control')
    print('two-unit control 904 bytes, rejected by extent')
    obj = build(3)
    check(obj == build(3), 'double build')
    print('three-unit double build equal')
    for name, data in replay(obj).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        register()

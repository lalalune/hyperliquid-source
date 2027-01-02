"""Static #115 replay for the guarded order slot write at 0x23ddcc0."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'fold', HERE.parent / 'RE-006-cancel-fold-2704e50/verify.py')
fold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fold)
v, check, sha, ROOT = fold.v, fold.check, fold.sha, fold.ROOT
REL = HERE.relative_to(ROOT).as_posix()
VA, ANCHOR, CALLER = 0x23ddcc0, 0x2c2de60, 0x2c22790
PREFIX = 'node115-re006-slot-update-'


def build():
    matches = []
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', '-Clto=thin',
                        '-Ccodegen-units=16', '-Crelocation-model=pie', '-Coverflow-checks=yes',
                        '--emit=obj', '--out-dir', tmp, 'slot.rs'], cwd=HERE, check=True)
        for path in sorted(Path(tmp).glob('*.o')):
            with path.open('rb') as stream:
                elf = v.ELFFile(stream)
                for section in elf.iter_sections():
                    if not section.name.startswith('.rela.text._ZN4slot6update17h'):
                        continue
                    body = elf.get_section(section['sh_info'])
                    symbols = elf.get_section(section['sh_link'])
                    relocations = []
                    for r in section.iter_relocations():
                        sym = symbols.get_symbol(r['r_info_sym'])
                        name = sym.name or elf.get_section(sym['st_shndx']).name
                        relocations.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
                    refs = elf.get_section_by_name('.rela.eh_frame')
                    syms = elf.get_section(refs['sh_link'])
                    start, = [r['r_offset'] - 8 for r in refs.iter_relocations()
                              if syms.get_symbol(r['r_info_sym'])['st_shndx'] == section['sh_info']
                              and r['r_info_type'] == 2 and r['r_addend'] == 0]
                    frames = elf.get_section_by_name('.eh_frame').data()
                    cie = start + 4 - fold.word(frames, start + 4)
                    matches.append((body.data(), relocations, fold.record(frames, start),
                                    fold.record(frames, cie)))
    match, = matches
    return match


def decode(x):
    return v.decode(x, v.data('.text', x, v.fde(x)[0]))


def resolve():
    # Derive all destinations from a different registered caller.
    v.registered(ANCHOR, 'orderbook')
    other = decode(ANCHOR)
    calls = v.calls(other)
    lookup, panic = calls[0x9f], calls[0x1f7]
    v.registered(lookup, 'foundation')
    v.registered(panic, 'foundation')
    got, = [s for s, addr in v.slots.items() if addr == panic]
    lea = other[0x1ea]
    check(lea.mnemonic == 'lea' and lea.op_str.startswith('rdx, [rip '), 'anchor location')
    loc = lea.address + lea.size + lea.operands[1].mem.disp
    ptr, = [a for s, i, a in struct.iter_unpack('<QQq', v.section('.rela.dyn').data())
            if i == 8 and s == loc]
    size, line, column = struct.unpack('<QII', v.data('.data.rel.ro', loc + 8, 16))
    check(v.data('.rodata', ptr, size).endswith(b'z_vendor/indexmap/src/map.rs')
          and (line, column) == (762, 26), 'IndexMap location')
    print(f'anchor={ANCHOR:#x} find={lookup:#x} location={loc:#x} indexmap/src/map.rs:762:26 '
          f'bounds={got:#x}->{panic:#x}')
    return lookup, loc, got


def place(body, rel, destinations):
    check([(o, k, a) for o, k, a, s in rel] ==
          [(0x66, 4, -4), (0xbd, 2, -4), (0xc9, 9, -4)], 'relocation fields')
    result = bytearray(body)
    for (off, _, add, symbol), dest, role in zip(
            rel, destinations, ('4Core4find', '.data.rel.ro.', 'panic_bounds_check'), strict=True):
        check(role in symbol, 'relocation role')
        struct.pack_into('<i', result, off, dest + add - (VA + off))
    return bytes(result)


def compare(body):
    check(v.fde(VA) == (len(body), None) and len(body) == 205, 'extent')
    check(body == v.data('.text', VA, len(body)), 'placed bytes')


def verify():
    target = 'artifacts/node/115/hl-node'
    v.image = (ROOT / target).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    first = build()
    check(first == build(), 'double build')
    raw, rel, frame, cie = first
    with (ROOT / target).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, _ = v.bindings()
        v.windows = {w['start']: w for w in json.loads(
            (ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']}
        v.registered(VA, 'orderbook')
        dest = resolve()
        placed = place(raw, rel, dest)
        compare(placed)
        caller = decode(CALLER)
        off = 0x2c24433 - CALLER
        v.expect(caller, off, 'call 0x23ddcc0')
        ins = decode(VA)
        check(set(ins) == v.reachable(VA, ins, [0]), 'orphan instructions')
        check(v.calls(ins) == {0x65: dest[0], 0xc7: v.slots[dest[2]]}, 'calls')
        for k, op in [(0x15, 'je 0x23ddd70'), (0x74, 'jae 0x23ddd7a'),
                      (0x90, 'jae 0x23ddd70'), (0xa0, 'cmp dword ptr [rax + rcx], 2'),
                      (0xa9, 'mov qword ptr [rax + 0xe8], rdx')]:
            v.expect(ins, k, op)
        f = v.index[VA]
        tf = v.data('.eh_frame', f, len(frame))
        c = f + 4 - fold.word(tf, 4)
        check(cie == v.data('.eh_frame', c, len(cie)), 'CIE')
        check(frame[:4] + frame[12:] == tf[:4] + tf[12:], 'CFI')
        print(f'caller=0x2c24433 FDE={f:#x} CIE={c:#x} CFI={frame[17:].hex()} insns={len(ins)}')
        diff = [i for i, (x, y) in enumerate(zip(raw, placed)) if x != y]
        print('double build', sha(raw), 'unlinked differences', diff)
        print('placed 205/205', sha(placed))
        v.reject('extent', lambda: compare(placed[:-1]))
        for i in range(3):
            wrong = list(dest)
            wrong[i] += 8
            v.reject('placed bytes', lambda: compare(place(raw, rel, wrong)))
        for pos in [0x75, 0xa3, 0xac]:
            bad = bytearray(placed)
            bad[pos] ^= 1
            v.reject('placed bytes', lambda: compare(bad))
    window = dict(id=PREFIX + '23ddcc0', component='orderbook', target='node115',
                  label='Order ID lookup and occupied slab slot +0xe8 update (0x23ddcc0)',
                  start=VA, end=VA + len(raw), target_body_sha256=sha(placed),
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete #115 FDE and CFI, caller at 0x2c24433. Rust 1.95.0 with three operands independently placed via 0x2c2de60.',
                  source=dict(path=REL + '/bodies.bin', encoding='binary', offset=0, body_sha256=sha(placed)),
                  evidence=REL + '/windows.json', relocations=None)
    doc = dict(target=dict(path=target, sha256=v.SHA), windows=[window], unlinked=raw.hex(),
               unlinked_sha256=sha(raw), unlinked_differences=diff, relocation_records=rel,
               destinations=list(map(hex, dest)), rust_sha256=sha((HERE / 'slot.rs').read_bytes()))
    return {'bodies.bin': placed, 'windows.json': (json.dumps(doc, indent=2) + '\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for filename, data in verify().items():
        if args.write:
            (HERE / filename).write_bytes(data)
        check((HERE / filename).read_bytes() == data, filename)

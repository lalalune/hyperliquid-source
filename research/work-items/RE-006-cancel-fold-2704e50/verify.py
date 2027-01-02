"""Static replay of the #115 cancellation fold, including the exceptional exit."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
CALLEE = HERE.parent / 'RE-006-node115-orderbook-cancel-by-id-match'
VA, CANCEL, COLLECT = 0x2704e50, 0x2c6ad70, 0x231d1c0
PREFIX = 'node115-re006-cancel-fold-'


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load(HERE.parent / 'RE-006-node115-whole-orderbook-proof/verify.py')
check, sha = v.check, v.digest


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', '-Clto=thin',
                        '-Ccodegen-units=16', '--emit=obj', str(HERE / 'batch.rs')],
                       check=True, cwd=tmp)
        found = []
        for path in Path(tmp).glob('*.o'):
            with path.open('rb') as stream:
                elf = v.ELFFile(stream)
                for sec in elf.iter_sections():
                    if not (sec.name.startswith('.rela.text.') and '4fold' in sec.name):
                        continue
                    syms = elf.get_section(sec['sh_link'])
                    rel = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                            syms.get_symbol(r['r_info_sym']).name) for r in sec.iter_relocations()]
                    if not any('ob_cancel_order_t2c6ad70' in r[3] for r in rel):
                        continue
                    name = sec.name[len('.rela.text.'):]
                    body = elf.get_section(sec['sh_info']).data()
                    lsda = elf.get_section_by_name('.gcc_except_table.' + name).data()
                    frame = elf.get_section_by_name('.eh_frame').data()
                    refs = elf.get_section_by_name('.rela.eh_frame')
                    symbols = elf.get_section(refs['sh_link'])
                    fields = {}
                    for r in refs.iter_relocations():
                        sym = symbols.get_symbol(r['r_info_sym'])
                        if r['r_info_type'] == 2 and r['r_addend'] == 0:
                            key = sym.name or elf.get_section(sym['st_shndx']).name
                            fields[key] = r['r_offset']
                    f = fields['.text.' + name] - 8
                    check(fields['.gcc_except_table.' + name] == f + 17, 'LSDA reference')
                    cie = f + 4 - word(frame, f + 4)
                    found.append((name, body, rel, record(frame, cie), record(frame, f), lsda))
        result, = found
        return result


def word(data, off):
    return struct.unpack_from('<i', data, off)[0]


def record(data, pos):
    size = word(data, pos)
    if size < 0 or pos + 4 + size > len(data):
        raise ValueError('record length out of bounds')
    return data[pos:pos + 4 + size]


def unwind(cie, fde, lsda):
    addr = v.index[VA]
    target = v.data('.eh_frame', addr, len(fde))
    c = addr + 4 - word(target, 4)
    tc = v.data('.eh_frame', c, len(cie))
    check(cie[:19] + cie[23:] == tc[:19] + tc[23:], 'CIE')
    check(fde[:4] + fde[12:17] + fde[21:] == target[:4] + target[12:17] + target[21:], 'CFI')
    check(len(lsda) == 16 and v.data('.gcc_except_table', v.fde(VA)[1], 16) == lsda, 'LSDA')
    slot = c + 19 + word(tc, 19)
    personality, = [a for s, i, a in struct.iter_unpack('<QQq', v.section('.rela.dyn').data())
                    if s == slot and i == 8]
    print(f'CIE={c:#x} personality={slot:#x}->{personality:#x} CFI={fde[21:].hex()} LSDA={lsda.hex()}')


def place(body, rel):
    free, = [s for s, a in v.slots.items() if a == v.FREE]
    placed = bytearray(body)
    bindings = []
    for offset, kind, add, name in rel:
        if 'ob_cancel_order_t2c6ad70' in name:
            expected, dest = 4, CANCEL
        elif name == '_rjem_sdallocx':
            expected, dest = 9, free
        else:
            check(name == '_Unwind_Resume', 'unknown symbol')
            expected, dest = 4, v.resume
        check(kind == expected and add == -4, 'relocation')
        struct.pack_into('<i', placed, offset, dest + add - (VA + offset))
        bindings.append([offset, kind, add, name, hex(dest)])
    check([r[0] for r in bindings] == [0x138, 0x1c7, 0x207, 0x20f], 'operand set')
    return bytes(placed), bindings


def compare(placed):
    check(v.fde(VA)[0] == len(placed) == 531, 'extent')
    check(v.data('.text', VA, len(placed)) == placed, 'placed bytes')


def check_path():
    for x, off in [(0x2c2c470, 0x12b), (0x2c2f7d0, 0x137), (COLLECT, 0xbc)]:
        n = v.fde(x)[0]
        ins = v.decode(x, v.data('.text', x, n))
        dst = VA if x == COLLECT else COLLECT
        check(off in v.reachable(x, ins, [0]) and v.calls(ins)[off] == dst, 'incoming call')
        print(f'{x:#x}+{off:#x} -> {dst:#x}')
    check(v.pads(v.fde(COLLECT)[1])[1] == (0xb2, 0xc1, 0xe1, 0), 'caller pad')
    check(v.calls(ins)[0xe7] == 0x22fc7f0, 'caller vector cleanup')
    edges = {0x137: CANCEL, 0x1c5: v.FREE, 0x205: v.FREE, 0x20e: v.resume}
    loop = v.inspect(VA, 531, edges, {0x137: 0x1dd})
    for off, op in [(0x2a, 'je 0x2704ff0'), (0x5a, 'imul rcx, rbp, 0x70'),
                    (0xc7, 'add rbx, 0x20'), (0x144, 'cmp eax, 0x1a2'),
                    (0x1ac, 'mov qword ptr [rax], rbp'), (0x1e8, 'mov qword ptr [rax], rbp')]:
        v.expect(loop, off, op)


def replay():
    target = 'artifacts/node/115/hl-node'
    v.image = (ROOT / target).read_bytes()
    check(sha(v.image) == v.SHA, 'node SHA')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    result = build()
    check(build() == result, 'double build')
    name, body, rel, cie, frame, lsda = result
    with (ROOT / target).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        v.windows = {w['start']: w for w in json.loads(
            (ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']}
        v.registered(VA, 'orderbook')
        v.registered(CANCEL, 'orderbook')
        v.registered(v.FREE, 'foundation')
        v.registered(0x22fc7f0, 'abci')
        placed, bindings = place(body, rel)
        compare(placed)
        check_path()
        unwind(cie, frame, lsda)
        diff = [i for i, (a, b) in enumerate(zip(body, placed)) if a != b]
        print('double build', sha(body), 'unlinked differences', diff)
        print('placed 531/531', sha(placed), 'no masks')
        v.reject('extent', lambda: compare(placed[:-1]))
        for pos in [0x146, 0x138, 0x1c7, 0x207, 0x20f, 0x1e8]:
            bad = bytearray(placed)
            bad[pos] ^= 1
            print(f'flip +{pos:#x}')
            v.reject('placed bytes', lambda: compare(bad))
        v.reject('LSDA', lambda: unwind(cie, frame, lsda[:-1] + b'\x01'))
    window = dict(id=PREFIX + '2704e50', label='Orderbook cancel batch IntoIter::fold (0x2704e50)',
                  component='orderbook', target='node115', start=VA, end=VA + len(body),
                  target_body_sha256=sha(placed), source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete #115 .text FDE, caller, CFI and LSDA checked. Rust 1.95.0 ThinLTO with four placed RELA fields.',
                  source=dict(path=REL + '/bodies.bin', encoding='binary', offset=0, body_sha256=sha(placed)),
                  evidence=REL + '/windows.json', relocations=None)
    doc = dict(target=dict(path=target, sha256=v.SHA), windows=[window], symbol=name,
               unlinked=body.hex(), unlinked_sha256=sha(body), unlinked_differences=diff,
               relocations_offset_type_addend_symbol_destination=bindings,
               rust_inputs={f.relative_to(ROOT).as_posix(): sha(f.read_bytes())
                            for f in [HERE / 'batch.rs', CALLEE / 'lib_jem.rs']})
    return {'bodies.bin': placed, 'windows.json': (json.dumps(doc, indent=2) + '\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for filename, data in replay().items():
        if args.write:
            (HERE / filename).write_bytes(data)
        check((HERE / filename).read_bytes() == data, filename)

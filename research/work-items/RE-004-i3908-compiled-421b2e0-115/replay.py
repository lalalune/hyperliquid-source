# SPDX-License-Identifier: MIT
"""Compile the #3908 caller and #3916 lookup together. Never link or run."""
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / 'research/work-items'
NAME = ITEMS / 'RE-004-i3908-spot-token-name/l1/src/spot_meta.rs'
BOOK = ITEMS / 'RE-007-i3916-risk-book-side-of-exact-3c087b0/main.rs'
VENDOR = ROOT / 'src/node115-risk-spot-hold-release/vendor'
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = {'name': 0x421b2e0, 'side_of': 0x3c087b0}
SIZE = {'name': 331, 'side_of': 338}
# (offset, x86-64 relocation number) for complete symbols.
FIELDS = {
    'name': [(34,9),(98,9),(110,2),(124,9),(179,9),(202,9),(221,9),
             (279,2),(285,9),(311,9),(327,9)],
    'side_of': [(69,4),(83,4),(194,4),(208,4),(297,2),(312,9),(319,2),(334,9)]
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def target():
    with NODE.open('rb') as f:
        h = sha256()
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
        require(h.hexdigest() == SHA, 'node SHA')
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        bodies = {}
        for name, va in VA.items():
            f.seek(text['sh_offset'] + va - text['sh_addr'])
            bodies[name] = f.read(SIZE[name])
        caller = bodies['name']
        require(caller[32:34] == b'\xff\x15', 'call opcode')
        slot = VA['name'] + 38 + struct.unpack_from('<i', caller, 34)[0]
        require(slot == 0x64e5a60, 'GOT slot')
        records = elf.get_section_by_name('.rela.dyn').data()
        (dest,) = [a for p, info, a in struct.iter_unpack('<QQq', records)
                   if p == slot and info == 8]
        require(dest == VA['side_of'], 'R_X86_64_RELATIVE')
        return bodies, slot, dest


def compile_in(root, *args):
    # One implicit job, no additional jobserver tokens.
    rd, wr = os.pipe()
    try:
        flags = f'-j --jobserver-auth={rd},{wr}'
        subprocess.run(['rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu',
                        '-O', '-Ccodegen-units=2', '-Coverflow-checks=yes', '-L', '.', *args],
                       cwd=root, check=True, pass_fds=(rd, wr),
                       env=dict(os.environ, CARGO_MAKEFLAGS=flags))
    finally:
        os.close(rd)
        os.close(wr)


def build(root, joined, reverse=False):
    src = root / 'l1/src'
    src.mkdir(parents=True)
    caller = NAME.read_text(encoding="utf-8")
    require(sha256(caller.encode()).hexdigest() ==
            '91d6a34d14433309ebb56ac879e06f61e7c417eef833372cfdb9d0cb8531b134', 'name input')
    deps = []
    if joined:
        for crate, version, flags in [
            ('equivalent', '1.0.2', []),
            ('hashbrown', '0.15.4', ['--edition=2021']),
            ('indexmap', '2.10.0', ['--edition=2021', '--cfg', 'feature="std"',
                                    '--extern', 'equivalent=libequivalent.rlib',
                                    '--extern', 'hashbrown=libhashbrown.rlib'])]:
            compile_in(root, '--crate-name', crate, '--crate-type=rlib', *flags,
                       VENDOR / f'{crate}-{version}/src/lib.rs')
        deps = ['--extern', 'indexmap=libindexmap.rlib']
        book = BOOK.read_text(encoding="utf-8")
        require(sha256(book.encode()).hexdigest() ==
                'bdf69f11eb02da11e5d621c9e55f847f7cbd1b16fe1b3f51a14858b754134730', 'book input')
        # Export existing entry points from the cdylib. no_mangle is an unsafe
        # attribute. The positive build preserves all function bodies verbatim.
        book = book.removeprefix('#![forbid(unsafe_code)]\n')
        book = book.replace('\npub fn ', '\n#[no_mangle]\npub fn ')
        if reverse:
            book = book.replace('Some((id, Side::A))', 'Some((id, Side::B))', 1)
        (src / 'book.rs').write_text(book, encoding="utf-8")
        (src / 'contract.rs').write_bytes((HERE / 'contract.rs').read_bytes())
        start = caller.index('extern "Rust"')
        end = caller.index('}', start) + 1
        caller = caller[:start] + 'pub mod book;\ninclude!("contract.rs");\n' + caller[end:]
        caller = caller.replace('source: [u64; 28]', 'source: book::Book').replace(
            'unsafe { outcome(&table.source, key) }', 'side_of(&table.source, key)')
    (src / 'spot_meta.rs').write_text(caller, encoding="utf-8")
    compile_in(root, '--edition=2021', *deps, '--crate-type=cdylib', '-Clto=thin',
               '--emit=obj', '-Cllvm-args=-inline-threshold=225',
               '-Cllvm-args=-inline-cold-callsite-threshold=25', 'l1/src/spot_meta.rs')
    found = {}
    for obj in root.glob('spot_meta.spot_meta.*.o'):
        with obj.open('rb') as f:
            elf = ELFFile(f)
            symbols = elf.get_section_by_name('.symtab')
            for sym in symbols.iter_symbols():
                if sym.name not in VA or sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                section = elf.get_section(sym['st_shndx'])
                require(sym.name not in found and sym['st_info']['type'] == 'STT_FUNC'
                        and sym['st_value'] == 0 and sym['st_size'] == section['sh_size'],
                        'whole unique function')
                rel = elf.get_section_by_name('.rela' + section.name)
                fields = []
                for r in rel.iter_relocations():
                    ref = symbols.get_symbol(r['r_info_sym'])
                    if sym.name == 'name' and r['r_offset'] == 34 and joined:
                        require(ref['st_info']['type'] == 'STT_FUNC' and
                                ref['st_size'] == elf.get_section(ref['st_shndx'])['sh_size'] and
                                elf.get_section(ref['st_shndx']).name == '.text.side_of',
                                'local definition of side_of')
                    fields.append((r['r_offset'], r['r_info_type'], r['r_addend'],
                                   ref.name, ref['st_shndx'] != 'SHN_UNDEF'))
                found[sym.name] = (section.data(), fields)
    return found


def validate(data, bodies, slot, dest, joined, verbose=False):
    require(set(data) == (set(VA) if joined else {'name'}), 'definitions')
    for name in sorted(data):
        raw, rel = data[name]
        expected = bodies[name]
        require(len(raw) == len(expected) == SIZE[name], name + ' extent')
        require([(p, k) for p, k, *_ in rel] == FIELDS[name], name + ' RELA')
        require(all(a == -4 and raw[p:p+4] == bytes(4) for p, _, a, *_ in rel),
                name + ' addends')
        mask = {p+i for p, *_ in rel for i in range(4)}
        diff = {i for i, (a, b) in enumerate(zip(raw, expected)) if a != b}
        if verbose:
            print(name, hex(VA[name]), 'object', raw.hex())
            print('target', expected.hex())
            print('RELA offsets/types', FIELDS[name], 'all addends -4')
            print('raw', len(raw)-len(diff), '/', len(raw), 'fixed',
                  len(raw)-len(mask)-len(diff-mask), '/', len(raw)-len(mask),
                  'unexpected', sorted(diff-mask))
        require(not diff-mask, name + ' fixed')
    p, kind, a, sym, defined = data['name'][1][0]
    require((sym, defined) == (('side_of', True) if joined else ('outcome', False)),
            'edge symbol')
    encoded = struct.pack('<i', slot + a - (VA['name'] + p))
    require(encoded == bodies['name'][p:p+4] and dest == VA['side_of'], 'edge placement')
    if verbose:
        print('name+34 GOTPCREL', sym, 'defined', defined, encoded.hex(),
              'slot', hex(slot), 'RELATIVE', hex(dest))


def run(joined, reverse=False):
    with TemporaryDirectory() as tmp:
        return build(Path(tmp), joined, reverse)


def main():
    require(sys.argv[1:] in (['baseline'], ['joined']), 'select baseline or joined')
    joined = sys.argv[1] == 'joined'
    print(HERE.name, sys.argv[1], SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    bodies, slot, dest = target()
    data = run(joined)
    validate(data, bodies, slot, dest, joined, True)
    if not joined:
        return
    require(data == run(True), 'repeat bodies and relocations')
    print('repeat bodies and relocations equal')

    def reject(candidate, reason, address=dest):
        try:
            validate(candidate, bodies, slot, address, True)
        except ValueError as err:
            require(str(err).startswith(reason), str(err))
            print('rejected', err)
        else:
            raise ValueError('accepted ' + reason)

    raw, rel = data['name']
    require(raw[23] == 0x48, 'receiver')
    reject(dict(data, name=(raw[:23] + bytes([0x50]) + raw[24:], rel)), 'name fixed')
    reject(dict(data, name=(raw, [(34, 9, -4, 'outcome', False)] + rel[1:])), 'edge symbol')
    reject(data, 'edge placement', dest + 1)
    bad = run(True, True)
    print('A returns B control extent', len(bad['side_of'][0]))
    reject(bad, 'side_of')


if __name__ == '__main__':
    main()

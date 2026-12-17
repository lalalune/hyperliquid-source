"""Optional offline extraction from pre-fetched public .crate archives."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

from elftools.elf.elffile import ELFFile

pins = {
    'idna_adapter-1.2.0': 'daca1df1c957320b2cf139ac61e7bd64fed304c5040df000a745aa1de3b4ef71',
    'idna_adapter-1.2.1': '3acae9609540aa318d1bc588455225fb2085b9ed0c4f6bd0d9d5bcd86f1a0344',
    'idna_adapter-1.2.2': 'cb68373c0d6620ef8105e855e7745e18b0d00d3bdb07fb532e434244cdb9a714',
    'icu_properties-1.5.1': '93d6020766cfc6302c15dbbc9c8778c37e62c14427cb7f6e601d849e092aeef5',
    'idna-1.0.3': '686f825264d630750a544639377bae737628043f20d38bbc029e8f29ea968a7e',
}


def read(name, file):
    path = Path(sys.argv[1]) / (name + '.crate')
    if sha256(path.read_bytes()).hexdigest() != pins[name]:
        raise ValueError(name)
    with tarfile.open(path) as archive:
        return archive.extractfile(f'{name}/src/{file}.rs').read().decode()


def build():
    for name in list(pins)[:3]:
        lines = read(name, 'lib').splitlines()
        shifts = [(n, line.index('1u32') + 1) for n, line in enumerate(lines, 1)
                  if '1u32 <<' in line and ('jt.' in line or 'bc.' in line)]
        print(name, shifts)
    lines = read('idna_adapter-1.2.0', 'lib').splitlines()
    props = read('icu_properties-1.5.1', 'props')
    uts = read('idna-1.0.3', 'uts46').splitlines()
    # Preserve public constant expressions and property values, omit ICU data providers.
    rust = ['#![no_std]', 'mod icu_properties {']
    for typ in ('JoiningType', 'BidiClass'):
        rust += [f'pub struct {typ}(pub u8);', f'impl {typ} {{']
        rust += re.findall(r'pub const \w+: ' + typ + r' = ' + typ + r'\(\d+\);', props)
        rust.append('}')
    rust += ['}', lines[142], lines[193], *lines[31:108]]
    names = re.findall(r'pub const (\w+_MASK):', '\n'.join(rust))
    rust += ['#[no_mangle] pub static MASKS: [u32; 8] = [',
             ','.join(name + '.0' for name in names), '];']
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        src = Path(tmp) / 'probe.rs'
        src.write_text('\n'.join(rust))
        obj = src.with_suffix('.o')
        subprocess.run(['rustc', '+1.95.0', '--crate-type=lib', '--emit=obj',
                        '-Copt-level=3', '-Coverflow-checks=yes', '-Anon_upper_case_globals', '-Adead_code',
                        str(src), '-o', str(obj)], check=True)
        with obj.open('rb') as file:
            data = ELFFile(file).get_section_by_name('.rodata.MASKS').data()
    for n in (1112, 1122):
        print('uts46', n, uts[n-1].strip())
    for i, name in enumerate(names):
        sites = [n for n, line in enumerate(uts, 1) if re.search(r'\b' + name + r'\b', line)]
        print(name, hex(int.from_bytes(data[i*4:i*4+4], 'little')), 'uts46', sites)


if __name__ == '__main__':
    build()

"""Build the fee reader in the vendored RE-008 exchange decoder graph."""
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-008-alt-exchange-book-rmp/harness'
SOURCE = ROOT / 'src/node115-fees/src/rate_map.rs'


def build(work):
    # Keep the harness at the same depth for the vendored relative paths.
    tree = work / 'reader/harness'
    tree.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(BASE, tree, dirs_exist_ok=True)
    src = tree / 'l/src/exch.rs'
    code = src.read_text(encoding="utf-8")
    i = code.index('#[derive(De)] #[serde(from = "FeeRateMapSerde")]')
    j = code.index('/// Dynamic exchange limits', i)
    implementation = SOURCE.read_text(encoding="utf-8").replace('//!', '//')
    implementation = implementation.replace('pub struct FeeRateMap',
        '#[derive(De)] #[serde(from = "FeeRateMapSerde")] pub struct FeeRateMap')
    src.write_text(code[:i] + implementation + (HERE / 'reader.rs').read_text(encoding="utf-8") + code[j:], encoding="utf-8")
    target = work / 'target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '-p', 'alt_state_decode_bin', '-j', '5'], cwd=tree, env=env, check=True)
    return target / 'release/deps'


def extract(folder):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    objects = sorted(folder.glob('alt_state_decode_bin*.alt_state_decode-*.rcgu.o.rcgu.o'))
    if not objects:
        raise ValueError('missing post-ThinLTO objects')
    # Resolve undefined references by symbol, across code generation units.
    definitions = {}
    wrapper = []
    for obj in objects:
        with obj.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or not isinstance(sym['st_shndx'], int):
                    continue
                if sym['st_info']['bind'] == 'STB_GLOBAL':
                    definitions.setdefault(sym.name, []).append((obj, sym.entry))
                if ('..exch..FeeRateMap$GT$11deserialize' in sym.name
                        and sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == 96):
                    wrapper.append((obj, sym.entry))
    (obj, entry), = wrapper
    with obj.open('rb') as f:
        elf = ELFFile(f)
        body = elf.get_section(entry.st_shndx).data()
        if len(body) != entry.st_size or entry.st_value:
            raise ValueError('expected a single function section')
        table = elf.get_section_by_name('.symtab')
        refs = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                 table.get_symbol(r['r_info_sym']).name)
                for s in elf.iter_sections() if isinstance(s, RelocationSection)
                and s['sh_info'] == entry.st_shndx for r in s.iter_relocations()]
    if [r[:3] for r in refs] != [(11, 2, -4), (26, 4, -4)]:
        raise ValueError('unexpected wrapper relocations')
    if 'deserialize_newtype_struct' not in refs[1][3]:
        raise ValueError('wrong callee')

    def resolve(name, kind):
        (path, symbol), = definitions[name]
        with path.open('rb') as f:
            section = ELFFile(f).get_section(symbol.st_shndx)
            if symbol.st_info.type != kind or symbol.st_value + symbol.st_size > section['sh_size']:
                raise ValueError('bad definition')
            return section.data()[symbol.st_value:symbol.st_value + symbol.st_size]

    return body, resolve(refs[0][3], 'STT_OBJECT'), resolve(refs[1][3], 'STT_FUNC')

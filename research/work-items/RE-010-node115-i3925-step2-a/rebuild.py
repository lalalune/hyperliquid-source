"""MIT. Compile the typed caller and disjoint witnesses, serially and offline."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
W = HERE.parent
H = W / 'RE-010-node115-action-dispatch-logic-byte-matches/harness'
V = W / 'RE-010-node115-validator-dispatch'
ORIG = W / 'RE-010-node115-sub-account-modify'
RENAME = W / 'RE-010-i3925-vaults-rename-exits'
SRC = W / 'RE-010-node115-account-wrappers/main.rs'
VECTORS = ROOT / 'src/vaults/tests/rename_115.tsv'
SCRATCH = ROOT / 'work/i3925-step2-a'
BASE = '847db11145576bce72a6d590773ac9ff9b2f2e98'
PRIOR = W / 'RE-010-i3924-action-dispatch-relocations-wave1'


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    paths = [SRC, V / 'handlers.patch', V / 'boundary.rs', ORIG / 'modify.patch',
             ORIG / 'rebuilt.hex', VECTORS, RENAME / 'object.bin', RENAME / 'records.json',
             PRIOR / 'placed.bin', PRIOR / 'comparison.json', ORIG / 'records.json',
             W / 'RE-001-node115-reserve-growth/linked.bin',
             W / 'RE-001-node115-reserve-growth/comparison.json']
    paths += [H / 'Cargo.toml', H / 'Cargo.lock', H / 'ad_res_unit/src/other.rs']
    paths += list(H.glob('*/Cargo.toml')) + list(H.glob('ad_val_ref/src/*.rs'))
    paths += list(H.glob('eq_lib/src/*.rs'))
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}


def prepare(d, expression):
    shutil.copy(SRC, d)
    shutil.copy(V / 'boundary.rs', d)
    shutil.copy(H / 'ad_res_unit/src/other.rs', d)
    for src in (HERE / 'writer.rs', HERE / 'cases.rs', VECTORS):
        shutil.copy(src, d)
    for patch in (V / 'handlers.patch', ORIG / 'modify.patch', HERE / 'projection.diff'):
        subprocess.run(['patch', '-s', '--fuzz=0', '-p1'], input=patch.read_bytes(),
                       cwd=d, check=True)
        if patch.name == 'modify.patch':
            check(sha((d / 'main.rs').read_bytes()) ==
                  'a2366a83658cd1f5b727615dcf1847e5768205b4bdc540db5491ec956d34aace',
                  'wrong pre-projection Rust')
    main = d / 'main.rs'
    text = main.read_text(encoding="utf-8")
    check(text.count('z.as_str().to_owned()') == 1, 'name expression')
    main.write_text(text.replace('z.as_str().to_owned()', expression), encoding="utf-8")
    return {f.name: sha(f.read_bytes()) for f in sorted(d.glob('*.rs'))}


def section(elf, symbol, tab):
    sec = elf.get_section(symbol['st_shndx'])
    check(symbol['st_value'] == 0 and symbol['st_size'] == sec.data_size and
          sec['sh_flags'] & 4 and symbol['st_info']['type'] == 'STT_FUNC', symbol.name)
    rels = elf.get_section_by_name('.rela' + sec.name)
    check(rels['sh_info'] == symbol['st_shndx'], 'relocation target section')
    fields = []
    for r in rels.iter_relocations():
        ref = tab.get_symbol(r['r_info_sym'])
        name = ref.name or elf.get_section(ref['st_shndx']).name
        fields.append(dict(offset=r['r_offset'], kind=r['r_info_type'],
                           addend=r['r_addend'], symbol=name, width=4))
    table = elf.get_section_by_name('.gcc_except_table.' + symbol.name)
    check(table and not elf.get_section_by_name('.rela' + table.name), 'exception table')
    return dict(symbol=symbol.name, section=sec.name, fields=fields, lsda=table.data().hex(),
                body=sec.data().hex(), sha256=sha(sec.data()), length=sec.data_size)


def extract(d, selected):
    result = {}
    for path in sorted(d.glob('main.main.*.rcgu.o')):
        with path.open('rb') as f:
            obj = ELFFile(f)
            tab = obj.get_section_by_name('.symtab')
            for sym in tab.iter_symbols():
                if sym['st_size'] and 'e2b_' in sym.name:
                    for key in selected:
                        if f'e2b_{key}17h' in sym.name:
                            check(key not in result, 'duplicate ' + key)
                            result[key] = section(obj, sym, tab)
    check(result.keys() == set(selected), 'absent object root')
    return result


def location(d, fields):
    name, = [r['symbol'] for r in fields if r['kind'] == 2]
    found = []
    for path in d.glob('main.main.*.rcgu.o'):
        with path.open('rb') as f:
            obj = ELFFile(f)
            tab = obj.get_section_by_name('.symtab')
            for sym in tab.get_symbol_by_name(name) or []:
                if not sym['st_size']:
                    continue
                sec = obj.get_section(sym['st_shndx'])
                rec = sec.data()
                check(sym['st_value'] == 0 and len(rec) == sym['st_size'] == 24, 'Location')
                r, = obj.get_section_by_name('.rela' + sec.name).iter_relocations()
                check((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0),
                      'Location filename relocation')
                filename = tab.get_symbol(r['r_info_sym'])
                start = filename['st_value']
                size = int.from_bytes(rec[8:16], 'little')
                link = obj.get_section(filename['st_shndx']).data()[start:start+size]
                suffix = b'indexmap-2.5.0/src/map.rs'
                check(link.endswith(suffix) and rec[:8] == bytes(8), 'map.rs source')
                found.append(dict(suffix=suffix.decode(), line=int.from_bytes(rec[16:20], 'little'),
                                  column=int.from_bytes(rec[20:], 'little'), pointer='R_X86_64_64'))
    loc, = found
    return loc


def tests(d, cmd):
    text = (d / 'main.rs').read_text(encoding="utf-8")
    begin = text.index('Exchange {', text.index('fn main()'))
    end = text.index(';', text.index('links: 0', begin))
    body = text + '\nfn fresh() -> Exchange {\n    ' + text[begin:end] + '\n}\nmod cases;\n'
    (d / 'tests.rs').write_text(body, encoding="utf-8")
    subprocess.run(cmd + ['--test', 'tests.rs'], cwd=d, check=True)
    subprocess.run(['./tests', 'cases::', '--test-threads=1'], cwd=d, check=True)
    # Misroute the write to the effective user after successful admission.
    start = body.index('pub fn e2b_sub(')
    mutant = body[:start] + body[start:].replace(
        'let sender = *user;', 'let sender = ex.alias_table.get(user).copied().unwrap_or(*user);', 1)
    check(mutant != body, 'sender control')
    (d / 'mutant.rs').write_text(mutant, encoding="utf-8")
    subprocess.run(cmd + ['--test', 'mutant.rs'], cwd=d, check=True)
    case = 'cases::distinct_sender_and_effective_user'
    result = subprocess.run(['./mutant', '--exact', case, '--test-threads=1'],
                            cwd=d, capture_output=True, text=True)
    check(result.returncode == 101 and case + ' ... FAILED' in result.stdout and
          'left: 230' in result.stdout and 'right: 418' in result.stdout, result.stdout)
    print('Wrong-sender Rust control rejected: duplicate 0xe6 instead of success 0x1a2', flush=True)


def build():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    os.environ.update(CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true',
                      TMPDIR=str(SCRATCH), LC_ALL='C')
    for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'JEMALLOC_OVERRIDE'):
        os.environ.pop(key, None)
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in version and
          'host: x86_64-unknown-linux-gnu' in version, 'requires Linux x86-64 Rust 1.95.0')
    print(version.rstrip(), flush=True)
    target = SCRATCH / 'deps'
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '-j', '1',
                    '--release', '--manifest-path', str(H / 'Cargo.toml'),
                    '--target-dir', str(target), '-p', 'ad_val_ref', '--quiet'], check=True)
    deps = target / 'release/deps'

    def external(name):
        lib, = deps.glob('lib' + name + '-*.rlib')
        return ['--extern', f'{name}={lib}']

    rust = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
            '-L', 'dependency=' + str(deps)] + external('indexmap')
    caller = rust + ['-Ccodegen-units=16', '-Clto=thin', '--extern', 'boundary=libboundary.rlib']
    caller += external('eq_lib') + external('tikv_jemallocator')
    runs = {}
    for key, expression in [('first', 'z.as_str().to_owned()'), ('second', 'z.as_str().to_owned()'),
                            ('clone', 'z.clone()'), ('boxed', 'String::from(Box::<str>::from(z.as_str()))')]:
        with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
            d = Path(tmp)
            sources = prepare(d, expression)
            subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=d, check=True)
            subprocess.run(caller + ['--emit=obj', 'main.rs'], cwd=d, check=True)
            keys = ['sub', 'stream', 'nop', 'claim'] if key in ('first', 'second') else ['sub']
            roots = extract(d, keys)
            print(key, expression, roots['sub']['length'], 'bytes', roots['sub']['sha256'], flush=True)
            runs[key] = dict(sources=sources, roots=roots, expression=expression)
            if key == 'first':
                tests(d, caller)
            if len(keys) > 1:
                runs[key]['location'] = location(d, roots['sub']['fields'])
    check(runs.pop('second') == runs['first'], 'serial builds differ')
    return runs

"""Build the two Rust callbacks and extract complete post-ThinLTO sections."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess

from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
BATCH = P.parent / 'RE-011-node115-evm-identity-batch-6'
W = ROOT / 'work/i3918-step2-a'
D = W / 'build/harness'
OUT = W / 'out'
CRATE = 'evm_identity_batch_6'
NAMES = {'wide': '9read_wide17h', 'narrow': '11read_narrow17h',
         'drop': '51drop_in_place$LT$alloy_sol_types..errors..Error$GT$17h'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(path):
    data = path.read_bytes()
    obj = ELFFile(io.BytesIO(data))
    symtab = obj.get_section_by_name('.symtab')
    for sym in symtab.iter_symbols():
        if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
            continue
        for name, needle in NAMES.items():
            if needle not in sym.name:
                continue
            idx = sym['st_shndx']
            section = obj.get_section(idx)
            body = section.data()
            assert sym['st_value'] == 0 and len(body) == sym['st_size']
            rels = []
            for sec in obj.iter_sections():
                if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != idx:
                    continue
                for r in sec.iter_relocations():
                    ref = symtab.get_symbol(r['r_info_sym'])
                    symbol = ref.name or obj.get_section(ref['st_shndx']).name
                    row = dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                               addend=r['r_addend'], symbol=symbol)
                    if symbol.startswith('.LCPI'):
                        ptr = ref['st_value']
                        pool = obj.get_section(ref['st_shndx']).data()
                        row['constant'] = pool[ptr:ptr+16].hex()
                    rels.append(row)
            yield name, dict(symbol=sym.name, section=section.name, size=len(body),
                             object=path.name, object_sha256=sha(data), body_sha256=sha(body),
                             relocations=rels), body


def compile_once(units):
    # Scratch mirrors the established path depth, so the locked vendor paths need no edits.
    W.mkdir(parents=True, exist_ok=True)
    shutil.copytree(BATCH / 'harness', D, dirs_exist_ok=True)
    for name in ('main.rs', 'probe.rs'):
        shutil.copyfile(P / name, D / 'src' / name)
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_HOME=str(W/'cargo'),
               TMPDIR=str(W), CARGO_TARGET_DIR=str(OUT), RUSTFLAGS='-A warnings',
               CARGO_BUILD_JOBS='1', RUSTUP_NO_UPDATE_CHECK='1')
    env.pop('JEMALLOC_OVERRIDE', None)
    # Bound scratch size and force real recompilation. Reuse only dependency outputs.
    subprocess.run(['cargo', '+1.95.0', 'clean', '--offline', '--locked', '--release',
                    '--manifest-path', str(D/'Cargo.toml'), '--target-dir', str(OUT),
                    '-p', CRATE], cwd=ROOT, env=env, check=True)
    cmd = ['cargo', '+1.95.0', 'rustc', '--manifest-path', str((D/'Cargo.toml').relative_to(ROOT)),
           '--release', '--locked', '--offline', '-j1', '--message-format=json',
           '--', '-Csave-temps', f'-Ccodegen-units={units}']
    print(' '.join(cmd), flush=True)
    deps = OUT / 'release/deps'
    # -Csave-temps also leaves a native allocator archive per invocation.
    scratch = set(deps.glob('rustc??????'))
    log = subprocess.check_output(cmd, cwd=ROOT, env=env)
    for directory in set(deps.glob('rustc??????')) - scratch:
        for temp in directory.glob('libtikv_jemalloc_sys-*.rlib'):
            temp.unlink()
    events = [json.loads(line) for line in log.splitlines()]
    final, = [e for e in events if e['reason'] == 'compiler-artifact'
              and e['target']['name'] == CRATE]
    assert not final['fresh']
    # Cargo puts the binary at release/<name>, and all the CGUs share the deps hash.
    executable = Path(final['executable'])
    other, = [f for f in deps.glob(CRATE+'-*') if f.is_file() and f.samefile(executable)]
    paths = sorted(deps.glob(other.name+'.'+CRATE+'.*-cgu.*.rcgu.o'))
    assert 1 <= len(paths) <= units
    records, bodies = {}, {}
    for path in paths:
        for key, item, body in extract(path):
            assert key not in records
            bodies[key], records[key] = body, item
    assert records.keys() == NAMES.keys()
    return records, bodies, executable


def rebuild():
    import cases
    records = {}
    archive = bytearray()
    for units in (3, 1):
        original = None
        for run in (1, 2):
            meta, bodies, executable = compile_once(units)
            behavior = cases.check(executable)
            print('CGUs', units, 'pass', run, 'sizes', {k:len(bodies[k]) for k in NAMES},
                  'Rust cases', behavior['total'], flush=True)
            if original is None:
                original = meta, bodies, behavior
            else:
                assert original == (meta, bodies, behavior)
        for k in NAMES:
            meta[k]['offset'] = len(archive)
            archive.extend(bodies[k])
        records[str(units)] = dict(builds=2, functions=meta, tests=behavior)
    assert records['3']['tests'] == records['1']['tests']
    return records, bytes(archive)


if __name__ == '__main__':
    rec, raw = rebuild()
    (W/'compiled.json').write_text(json.dumps(rec, indent=2)+'\n', encoding="utf-8")
    (W/'raw.bin').write_bytes(raw)

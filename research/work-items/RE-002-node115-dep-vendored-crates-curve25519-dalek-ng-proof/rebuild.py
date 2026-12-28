"""Rebuild the reference library using only the locked public archive subset."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
import tomllib

from elftools.elf.elffile import ELFFile
from verify import PACKETS, TARGET, CURVE, check, digest, records

LOCK = PACKETS / 'RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock'
TRIPLE = 'x86_64-unknown-linux-gnu'


def prepare(cache, work, fetch):
    source = work / 'source'
    names = set('byteorder subtle-ng digest rand_core zeroize generic-array typenum '
                'version_check getrandom libc cfg-if wasi'.split()) | {CURVE}
    pins = {'digest': '0.9.0', 'rand_core': '0.6.4', 'getrandom': '0.2.17'}
    for r in tomllib.loads(LOCK.read_text(encoding="utf-8"))['package']:
        name, version = r['name'], r['version']
        if name not in names or pins.get(name, version) != version:
            continue
        path = cache / f'{name}-{version}.crate'
        if fetch and not path.exists():
            subprocess.run(['curl', '-fsSL', f'https://static.crates.io/crates/{name}/{path.name}',
                            '-o', path], check=True)
        data = path.read_bytes()
        check(digest(data) == r['checksum'], path)
        print(path.name, digest(data))
        with tarfile.open(fileobj=BytesIO(data)) as archive:
            archive.extractall(source, filter='data')
        (source / path.stem / '.cargo-checksum.json').write_text(
            json.dumps(dict(package=r['checksum'], files={})), encoding="utf-8")
        names.remove(name)
    check(not names, 'missing pins')
    (work / 'src').mkdir()
    (work / 'src/lib.rs').touch()
    (work / 'Cargo.toml').write_text("""[package]
name="curve-boundary-probe"
version="0.0.0"
edition="2021"
[workspace]
[dependencies]
curve25519-dalek-ng="=4.1.1"
[profile.release]
overflow-checks=true
""", encoding="utf-8")


def role(name):
    return re.sub(r'17h[0-9a-f]{16}E(\.llvm\.\d+)?$', '', name)


def compare(work):
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '-j2', '--release',
                    '--target', TRIPLE, '--config', 'source.crates-io.replace-with="inputs"',
                    '--config', 'source.inputs.directory="source"'], cwd=work, check=True)
    lib, = (work / 'target' / TRIPLE / 'release/deps').glob('libcurve25519_dalek_ng-*.rlib')
    objects = {}
    for member in subprocess.check_output(['ar', 't', lib]).splitlines():
        if not member.endswith(b'.o'):
            continue
        obj = ELFFile(BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and isinstance(sym['st_shndx'], int):
                sec = obj.get_section(sym['st_shndx'])
                objects[role(sym.name)] = (sec, obj.get_section_by_name('.rela' + sec.name))
    target = Path('artifacts/node/115/hl-node').read_bytes()
    check(digest(target) == TARGET, 'ELF')
    text = ELFFile(BytesIO(target)).get_section_by_name('.text')
    code = text.data()
    misses, total, count = [], 0, 0
    for va, r in records.items():
        name = role(r['symbol'])
        if name not in objects:
            print(hex(va), 'absent', name)
            misses.append(va)
            continue
        sec, rel = objects[name]
        buf = bytearray(sec.data())
        if digest(buf) != r['unlinked_sha256']:
            print(hex(va), 'different', len(buf), digest(buf), 'expected', r['length'])
            misses.append(va)
            continue
        fields = [(x['r_offset'], x['r_info_type'], x['r_addend'])
                  for x in rel.iter_relocations()] if rel else []
        for (off, kind, addend), ref in zip(fields, r['fields'], strict=True):
            check((off, kind, addend) == (ref['offset'], ref['kind'], ref['addend']), 'field')
            struct.pack_into('<i', buf, off, ref['destination'] + addend - va - off)
        pos = va - text['sh_addr']
        check(buf == code[pos:pos+len(buf)], 'linked bytes')
        total += len(buf)
        count += len(fields)
        print(hex(va), len(buf), len(fields), digest(buf))
    print('matched', len(records)-len(misses), 'bytes', total, 'fields', count)
    check(misses == [0x168c760, 0x168ded0], 'unexpected build differences')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true', help='download missing pinned inputs')
    args = parser.parse_args()
    cache = Path('work/dalek')
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        prepare(cache, Path(tmp), args.fetch)
        compare(Path(tmp))

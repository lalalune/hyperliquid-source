"""Compile other source forms of check_number and compare each with 0x41d5960.

python3 -B variants.py WORKDIR: WORKDIR must be new or empty; each form in variants/ replaces the body of
check_number in a copy of the workspace. vC is the form in ext/src/lib.rs.
"""
import importlib.util
import json
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('vote_global_check_number', HERE / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
ROOT = HERE.parents[2]


def main():
    work = Path(sys.argv[1]).resolve()
    packet.require(not work.exists() or not any(sorted(work.iterdir())), f'{work} must be a new or empty directory')
    image = packet.Image(packet.NODE.read_bytes())
    target = image.body(0x41d5960)
    source = (HERE / 'ext/src/lib.rs').read_text()
    head = source.index('pub fn check_number(text: &String) -> Result<(), Error> {' + chr(10)) + 58
    tail = source.index(chr(10) + '}' + chr(10), head) + 1
    for form in sorted((HERE / 'variants').glob('*.rs')):
        tree = work / form.stem / 'src'
        tree.parent.mkdir(parents=True)
        shutil.copytree(HERE, tree / HERE.relative_to(ROOT), ignore=shutil.ignore_patterns('variants', '__pycache__'))
        copy = tree / HERE.relative_to(ROOT)
        toml = (copy / 'Cargo.toml').read_text().replace('../../../src/', str(ROOT / 'src') + '/')
        (copy / 'Cargo.toml').write_text(toml)
        (copy / 'ext/src/lib.rs').write_text(source[:head] + form.read_text() + source[tail:])
        module = importlib.util.module_from_spec(importlib.util.spec_from_file_location('v', copy / 'verify.py'))
        module.__spec__.loader.exec_module(module)
        module.HERE, module.NODE = copy, packet.NODE
        found, _ = module.build(work / form.stem / 'target')
        body = b''
        objects = sorted((work / form.stem / 'target').glob(f'{packet.TRIPLE}/release/deps/app-*.ext-*.rcgu.o'))
        for path in objects:
            for name, data, fields in packet.functions(path):
                if name == 'check_number':
                    body, relocations = data, fields
        same = len(body) == len(target) and packet.compare(body, target, relocations)['relocation_qualified']
        print(json.dumps(dict(form=form.stem, bytes=len(body), target_bytes=len(target), equal_outside_relocations=same)))


if __name__ == '__main__':
    main()

"""Preserve the failed full-body comparison. No byte window is registered."""
import argparse
import json
import subprocess
import sys

from verify import HERE, ROOT, WORK, TARGET, ENTRIES, check, digest, elf

sys.path.append(str(HERE.parent / 'RE-002-node115-std-census'))
from census import object_functions


def build(directory):
    directory.mkdir(exist_ok=True, parents=True)
    stub = directory / 'liboutcome_stub.rlib'
    obj = directory / 'layout.o'
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
    subprocess.run([*flags, '--crate-type=rlib', HERE / 'outcome_stub.rs', '-o', stub], check=True, cwd=ROOT)
    subprocess.run([*flags, '--crate-type=bin', '--emit=obj', '-Crelocation-model=pie',
                    '-Ccodegen-units=1', '--extern', f'outcome_stub={stub}', HERE / 'layout.rs',
                    '-o', obj], check=True, cwd=ROOT)
    bodies = {}
    for symbols, body, relocs in object_functions(obj.read_bytes()):
        if not any('6record17h' in name for name in symbols):
            continue
        offsets = [off for _,off,_ in ENTRIES if off.to_bytes(4,'little') in body]
        disp, = offsets
        check(disp not in bodies, "ambiguous object")
        bodies[disp] = body, relocs
    check(len(bodies) == 2, "expected both layouts")
    return bodies


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    img = elf.load_image(expected=TARGET)
    candidates = build(WORK / 'outcome-a')
    check(candidates == build(WORK / 'outcome-b'), "two builds differ")
    comparison = {'target':TARGET,'masks':[], 'records':[]}
    for start, disp, _ in ENTRIES:
        body, relocs = candidates[disp]
        a, b = img.exact_fde(start)
        raw = img.blob[img.offset(a):img.offset(a)+b-a]
        mismatches = [i for i,(x,y) in enumerate(zip(raw,body)) if x != y]
        check(mismatches and mismatches[0] < 4, "reassess negative comparison")
        comparison['records'].append(dict(start=hex(a),end=hex(b),offset=hex(disp),
            target_hash=digest(raw),rebuilt=body.hex(),relocations=relocs,
            target_length=len(raw),object_length=len(body),unequal_offsets=mismatches))
        print(hex(a), "target", len(raw), "candidate", len(body), "different", len(mismatches),
              "first", mismatches[0])
    saved = HERE / 'negative.json'
    data = json.dumps(comparison,indent=2)+'\n'
    if args.save:
        saved.write_text(data)
    check(saved.read_text() == data, "negative evidence changed")

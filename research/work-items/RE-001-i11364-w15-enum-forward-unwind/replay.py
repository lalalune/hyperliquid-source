#!/usr/bin/env python3
"""MIT. Static rebuild and unwind comparison; never execute a compiled harness or target."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = HERE.parent
FAMILIES = [('RE-005-node115-serialization-enum-size-encoders', 'size_model'),
            ('RE-005-node115-serialization-forward-frame-encoders', 'bincode_model')]
UNWIND = WI / 'RE-005-node115-bincode-fork-unwind-records/verify.py'
CROSS = WI / 'RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py'

def sha(b):
    return hashlib.sha256(b).hexdigest()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def frames(obj, idx):
    eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == '.eh_frame']
    data = obj.section(eh)
    rel = {r[0]: r for r in obj.rel[eh]}
    pos, cies, found = 0, {}, []
    while pos < len(data):
        length, cid = struct.unpack_from('<II', data, pos)
        require(length != 0xffffffff and length >= 4, 'supported frame length')
        end = pos + 4 + length
        require(end <= len(data), 'frame boundary')
        if cid == 0:
            cies[pos] = data[pos:end]
        else:
            _, kind, add, sym = rel[pos + 8]
            _, typ, section, value, _ = obj.syms[sym]
            if section == idx:
                require(kind == 2 and add + (0 if typ == 3 else value) == 0, 'function FDE relocation')
                found.append(dict(cie=cies[pos + 4 - cid].hex(),
                                  program=data[pos + 16:end].hex(),
                                  fde_range=struct.unpack_from('<I', data, pos + 12)[0],
                                  last_in_object=end == len(data), raw_fde=data[pos:end].hex()))
        pos = end
    row, = found
    return row

def compare(target, row):
    start = int(row['start'], 16)
    f = target.fdes[start]
    cie = bytes.fromhex(row['cie'])
    require(cie[9:12] == b'zR\0', 'this bounded packet requires a zR CIE')
    program = bytes.fromhex(row['program'])
    # Linker aligns FDEs to 4; LLVM aligns the final object FDE to 8.
    trim = row['last_in_object'] and len(program) == len(f['program']) + 4 and program[-4:] == bytes(4)
    if trim:
        program = program[:-4]
    return dict(range_equal=f['range'] == row['size'] == row['fde_range'],
                cie_equal=target.cies[f['cie']] == cie,
                program_equal=f['program'] == program,
                hdr_entry_equal=target.table[start] == f['fde'],
                no_lsda_or_personality=target.cies[f['cie']][9:12] == b'zR\0',
                trailing_alignment_bytes_removed=4 if trim else 0)

def success(result):
    return all(v for k, v in result.items() if k != 'trailing_alignment_bytes_removed')

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true', help='record freshly measured results')
    a = ap.parse_args()
    inputs = json.loads((HERE / 'inputs.json').read_text(encoding="utf-8"))
    for path, digest in inputs.items():
        require(sha((ROOT / path).read_bytes()) == digest, 'input pin ' + path)
    subprocess.run([sys.executable, '-B', str(HERE / 'audit.py')] + (['--write'] if a.write else []), check=True)
    u = runpy.run_path(str(UNWIND))
    Object = runpy.run_path(str(CROSS))['Object']
    target = u['Target']((ROOT / u['TARGET']).read_bytes())
    versions = {name: subprocess.check_output(cmd, text=True).strip() for name, cmd in {
        'rustc': ['rustc', '+1.95.0', '-vV'], 'python': ['python3', '--version'],
        'ld': ['ld', '--version']}.items()}
    versions['ld'] = versions['ld'].splitlines()[0]
    rows, commands = [], []
    env = dict(os.environ, CARGO_BUILD_JOBS='2')
    (ROOT / 'work/w15').mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work/w15') as temp:
        temp = Path(temp)
        for family, crate in FAMILIES:
            source = WI / family
            m = runpy.run_path(str(source / 'rebuild.py'))
            committed = {r['start']: r for r in json.loads((source / 'records.json').read_text(encoding="utf-8"))['records']}
            for lib, program, key, start, units in m['WINDOWS']:
                dest = temp / program
                dest.mkdir()
                def run(args):
                    cmd = ['rustc', '+1.95.0', *m['base'].FLAGS, *map(str, args)]
                    commands.append([s.replace(str(temp), '<build>').replace(str(ROOT) + '/', '') for s in cmd])
                    p = subprocess.run(cmd, cwd=dest, env=env, text=True, capture_output=True)
                    require(p.returncode == 0, p.stdout + p.stderr)
                run(['--crate-type=rlib', '--crate-name=' + crate, '-Cembed-bitcode=yes', '-Ccodegen-units=1',
                     '-o', dest / ('lib' + crate + '.rlib'), source / ('harness/' + lib + '.rs')])
                run(['--crate-type=bin', '--crate-name=' + program, '-Clto=thin', '-Ccodegen-units=' + str(units),
                     '-Csave-temps', '--extern', crate + '=' + str(dest / ('lib' + crate + '.rlib')),
                     '--out-dir', dest, source / ('harness/' + program + '.rs')])
                hits = []
                for path in sorted(dest.glob(program + '.*.rcgu.o')):
                    raw = path.read_bytes()
                    if raw[:4] != b'\x7fELF':
                        continue
                    obj = Object(raw)
                    for name, kind, idx, value, size in obj.syms:
                        if kind != 2 or not idx or m['_classify'](program, name, size) != key:
                            continue
                        require(value == 0 and size == len(obj.section(idx)), 'whole function section')
                        body = obj.section(idx)
                        rec = committed[start]
                        require(sha(body) == rec['source_body_sha256'], 'recompiled source body')
                        reloc = sorted(obj.rel.get(idx, []))
                        require([(r[0], r[1], r[2]) for r in reloc] ==
                                [(r['offset'], r['type'], r['addend']) for r in rec['relocations']], 'relocation records')
                        mask = set()
                        for off, kind, _, _ in reloc:
                            require(kind in (2, 4, 9) and 0 <= off <= size - 4, '4-byte relocation mask')
                            mask.update(range(off, off + 4))
                        tb = target.body(start, size)
                        require(sha(tb) == rec['target_body_sha256'], 'target body digest')
                        require(all(x == y for i, (x,y) in enumerate(zip(body,tb)) if i not in mask), 'body binding')
                        f = target.fdes[start]
                        row = dict(start=hex(start), size=size, family=family, function=key, symbol=name,
                                   source_body_sha256=sha(body), target_body_sha256=sha(tb),
                                   body_raw_equal=body == tb, non_relocation_diffs=0,
                                   relocation_fields=[dict(offset=r[0], kind=r[1], addend=r[2], width=4) for r in reloc],
                                   target_fde=hex(f['fde']), target_cie=target.cies[f['cie']].hex(),
                                   target_program=f['program'].hex(), **frames(obj, idx))
                        row['comparison'] = compare(target, row)
                        hits.append(row)
                require(len(hits) == 1, f'{key}: expected one compiled function, got {len(hits)}')
                rows += hits
                print(hex(start), key, json.dumps(hits[0]['comparison']), flush=True)
    controls = dict(range=0, program=0, cie=0, cross_program=0)
    for row in rows:
        require(success(row['comparison']), row['start'] + ': unwind mismatch')
        for field, output in [('fde_range','range_equal'),('program','program_equal'),('cie','cie_equal')]:
            wrong = dict(row)
            if field == 'fde_range':
                wrong[field] += 1
            else:
                data = bytearray.fromhex(wrong[field]); data[-1] ^= 1; wrong[field] = data.hex()
            require(not compare(target, wrong)[output], 'corruption rejected: ' + field)
            controls['range' if field == 'fde_range' else field] += 1
        for other in rows:
            if other['program'] != row['program']:
                require(not compare(target, dict(row, program=other['program'], last_in_object=False))['program_equal'], 'cross-program rejected')
                controls['cross_program'] += 1
    result = dict(target_sha256=u['SHA256'], windows=rows, commands=commands,
                  controls_rejected=controls, total_windows=len(rows), code_bytes=sum(r['size'] for r in rows))
    output = HERE / 'measurements.json'
    if a.write:
        output.write_text(json.dumps(result, indent=2) + '\n', encoding="utf-8")
        (HERE / 'versions.json').write_text(json.dumps(versions, indent=2) + '\n', encoding="utf-8")
    else:
        require(json.loads(output.read_text(encoding="utf-8")) == result, 'replay equals committed measurements')
    print('PASS', len(rows), 'windows;', result['code_bytes'], 'code bytes;', controls)

if __name__ == '__main__':
    main()

"""RE-008. Linked ring lower-bound helper and its CFI. Static #115 analysis."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-008-node115-consensus-low-certificate-runs'
helpers = runpy.run_path(str(BASE / 'verify.py'))
ROOT, TARGET, SHA = (helpers[k] for k in ('ROOT', 'TARGET', 'SHA'))
image, sections, disassembly = (helpers[k] for k in ('image', 'sections', 'disassembly'))
require, compare, sha = (helpers[k] for k in ('require', 'compare', 'sha'))
SOURCE = HERE / 'main.rs'
START, END = 0x24c4810, 0x24c490a


def unwind(data, fde):
    sec, = [s for s in sections(data) if s['name'] == '.eh_frame']

    def record(addr):
        off = sec['offset'] + addr - sec['address']
        length, = struct.unpack_from('<I', data, off)
        return data[off:off+4+length]

    cie = record(fde['cie'])
    raw = record(fde['fde'])
    delta, pc = struct.unpack_from('<Ii', raw, 4)
    require(fde['fde'] + 4 - delta == fde['cie'], 'CIE reference')
    require(fde['fde'] + 8 + pc == fde['start'], 'PC reference')
    return dict(cie=cie.hex(), fde=raw.hex())


def compare_unwind(a, b):
    compare(a['cie'], b['cie'])
    # Only the two separately decoded section-relative fields are layout dependent.
    x, y = (bytes.fromhex(r['fde']) for r in (a, b))
    print('CFI target', x.hex(), 'compiled', y.hex())
    compare(x[12:16], y[12:16])
    require(x[16:] and y[16:] and not any(x[16:]) and not any(y[16:]),
            'leaf augmentation and CFI must contain only zero length and DW_CFA_nop')


def build(folder, mutant=False):
    for name in ['Cargo.toml', 'Cargo.lock', 'main.rs']:
        content = (HERE / name).read_text().replace('../../../src/', str(ROOT / 'src') + '/')
        if mutant and name == 'main.rs':
            content = content.replace('r.key < *key', 'r.key <= *key')
        (folder / name).write_text(content)
    env = dict(os.environ, CARGO_HOME=str(folder / 'home'), CARGO_TARGET_DIR=str(folder / 'target'))
    cmd = helpers['CARGO']
    print(' '.join(cmd), 'inclusive' if mutant else 'strict', flush=True)
    subprocess.run(cmd, check=True, cwd=folder, env=env)
    exe = folder / 'target/release/ring-lower-bound'
    data = exe.read_bytes()
    read, _ = image(data, True)
    row, = [line for line in subprocess.check_output(['nm', '-S', exe], text=True).splitlines()
            if line.endswith('E') and '15partition_point17h' in line]
    addr, size, kind, name = row.split()
    a, n = int(addr, 16), int(size, 16)
    require(kind.lower() == 't', 'not code')
    raw, fde = read(a, a+n)
    print('ELF', sha(data), name, n, sha(raw))
    return raw, dict(symbol=name.split('17h')[0], fde=fde, unwind=unwind(data, fde))


def dispatch(ops):
    expected = {
        0x2dd0704: 'mov rdi,r14', 0x2dd0707: 'mov rsi,rdx',
        0x2dd070a: 'call 24c4810', 0x2dd070f: 'mov rbp,QWORD PTR [r14+0x18]',
        0x2dd0713: 'mov r15,rbp', 0x2dd0716: 'sub r15,rax',
        0x2dd0719: 'jb 2dd0ac3',
    }
    for ip, ins in expected.items():
        require(ops.get(ip) == ins, f'unexpected dispatch at {ip:#x}')
    return {hex(k): v for k, v in expected.items()}


def verify(rebuild, write=False):
    print(HERE.name, 'node #115', SHA)
    archive, records = HERE / 'rebuilt.hex', HERE / 'records.json'
    require('registry+' not in (HERE / 'Cargo.lock').read_text(), 'registry dependency')
    if rebuild:
        version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
        require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong compiler')
        print(version, subprocess.check_output(['objdump', '--version'], text=True).splitlines()[0])
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            raw, compiled = build(Path(first))
            require((raw, compiled) == build(Path(second)), 'rebuild mismatch')
            changed, _ = build(Path(second), True)
            require(changed != raw, 'strictness control')
    else:
        raw = bytes.fromhex(archive.read_text())
        compiled = json.loads(records.read_text())['compiled']
    data = TARGET.read_bytes()
    require(sha(data) == SHA, 'target digest')
    read, fdes = image(data, False)
    target, fde = read(START, END)
    compare(target, raw)
    target_cfi = unwind(data, fde)
    compare_unwind(target_cfi, compiled['unwind'])
    require(fdes[0x2dd0650]['end'] == 0x2dd0b4c, 'caller extent')
    edges = dispatch(disassembly(TARGET, 0x2dd0650, 0x2dd0b4c))
    ops = disassembly(TARGET, START, END)
    require(ops[END-1] == 'ret', 'terminal instructions')
    for op in ops.values():
        require('rip' not in op and 'call' not in op and '(bad)' not in op, 'external edge')
        if op.startswith('j'):
            require(int(op.split()[1], 16) in ops, 'nonlocal branch')
    for i in range(len(raw)):
        changed = bytearray(raw)
        changed[i] ^= 1
        try:
            compare(target, changed)
        except ValueError:
            continue
        raise ValueError('mutation accepted')
    sources = [SOURCE, BASE / 'verify.py', HERE / 'main.rs', HERE / 'Cargo.toml', HERE / 'Cargo.lock']
    out = dict(target_sha256=SHA, sources={str(s.relative_to(ROOT)): sha(s.read_bytes()) for s in sources},
               compiled=compiled, dispatch=edges, windows=[dict(fde=fde, unwind=target_cfi, offset=0,
               raw_equal=len(raw), mutations_rejected=len(raw), sha256=sha(raw), masks=[], relocations=[])])
    if write and rebuild:
        archive.write_text(raw.hex() + '\n')
        records.write_text(json.dumps(out, indent=2, sort_keys=True) + '\n')
    compare(bytes.fromhex(archive.read_text()), raw)
    require(json.loads(records.read_text()) == out, 'record drift')
    print(hex(START), hex(END), len(raw), 'raw equal, byte mutations rejected', len(raw), 'CIE/range equal; leaf CFI nops only (padding differs)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    verify(args.rebuild, args.write)

"""RE-008. Linked short proposal sort and its CFI. Static #115 analysis."""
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
SOURCE = ROOT / 'src/node115-consensus/src/voting/proposal_order.rs'
START, END = 0x26d3cc0, 0x26d3e04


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
    compare(x[:4] + x[12:], y[:4] + y[12:])


def build(folder, mutant=False):
    for name in ['Cargo.toml', 'Cargo.lock', 'main.rs']:
        content = (HERE / name).read_text().replace('../../../src/', str(ROOT / 'src') + '/')
        if mutant and name == 'main.rs':
            content = content.replace(str(SOURCE), 'unsigned.rs')
            (folder / 'unsigned.rs').write_text(SOURCE.read_text().replace('pub i32', 'pub u32'))
        (folder / name).write_text(content)
    env = dict(os.environ, CARGO_HOME=str(folder / 'home'), CARGO_TARGET_DIR=str(folder / 'target'))
    cmd = helpers['CARGO']
    print(' '.join(cmd), 'unsigned' if mutant else 'signed', flush=True)
    subprocess.run(cmd, check=True, cwd=folder, env=env)
    exe = folder / 'target/release/proposal-order'
    data = exe.read_bytes()
    read, _ = image(data, True)
    row, = [line for line in subprocess.check_output(['nm', '-S', exe], text=True).splitlines()
            if line.endswith('E') and '_ZN4core5slice4sort6shared9smallsort25insertion_sort_shift_left' in line]
    addr, size, kind, name = row.split()
    a, n = int(addr, 16), int(size, 16)
    require(kind.lower() == 't', 'not code')
    raw, fde = read(a, a+n)
    print('ELF', sha(data), name, n, sha(raw))
    return raw, dict(symbol=name.split('17h')[0], fde=fde, unwind=unwind(data, fde))


def dispatch(ops):
    expected = {
        0x2e14acc: 'cmp r15,0x2', 0x2e14ad0: 'jae 2e152b5',
        0x2e152b5: 'cmp r15,0x15', 0x2e152b9: 'jae 2e152dd',
        0x2e152c3: 'mov edx,0x1', 0x2e152c8: 'mov rsi,r15',
        0x2e152cb: 'call 26d3cc0', 0x2e152d8: 'jmp 2e14ad6',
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
            require(changed != raw, 'signedness control')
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
    require(fdes[0x2e13ea0]['end'] == 0x2e153c9, 'caller extent')
    edges = dispatch(disassembly(TARGET, 0x2e13ea0, 0x2e153c9))
    ops = disassembly(TARGET, START, END)
    require(ops[END-2] == 'ud2' and ops[END-3] == 'ret', 'terminal instructions')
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
    print(hex(START), hex(END), len(raw), 'raw equal, byte mutations rejected', len(raw), 'CFI equal')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    verify(args.rebuild, args.write)

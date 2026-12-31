"""RE-008. Extract whole linked Rust symbols before opening the #115 image."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
# Reader, row decoder, short sort, compaction, threshold, ring shrink and tree builder.
CHAINS = [
    (0x2e3c2e0, 0x2e3c6b9, 0x232d270, 0x26c75f0, 0x2318520, 0x2e3c4c4, 0x24d0960, 0x239fc90),
    (0x2e3c6c0, 0x2e3cb5f, 0x232c8a0, 0x26ca5e0, 0x2319ad0, 0x2e3c856, 0x24d9a40, 0x23a49e0),
]
RANGES = [(0x2318520, 0x2318713), (0x2319ad0, 0x2319d4f)]
CARGO = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
         '--', '-C', 'link-arg=-Wl,--emit-relocs']


def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def compare(expected, body):
    require(expected == body, 'raw byte or extent mismatch')


def no_relocations(offsets, start, end):
    require(not any(start <= off < end for off in offsets), 'relocation inside leaf')


def image(data, linked):
    secs = sections(data)
    text, = (s for s in secs if s['name'] == '.text')
    fdes = {f['start']: f for f in eh_frame_records(data, secs)[1]}
    relocs = []
    for s in secs:
        if s['type'] in (4, 9):
            raw = data[s['offset']:s['offset'] + s['size']]
            fmt = '<QQq' if s['type'] == 4 else '<QQ'
            relocs.extend(r[0] for r in struct.iter_unpack(fmt, raw))
    if linked:
        require(any(s['name'] == '.rela.text' and s['size'] for s in secs), 'missing --emit-relocs')

    def body(a, b):
        require(text['address'] <= a < b <= text['address'] + text['size'], 'outside .text')
        fde = fdes[a]
        require(fde['end'] == b and fde['lsda'] is None, 'incomplete leaf or LSDA')
        no_relocations(relocs, a, b)
        i = text['offset'] + a - text['address']
        return data[i:i+b-a], fde

    return body, fdes


def disassembly(path, a, b):
    cmd = ['objdump', '-d', '-Mintel', '--no-show-raw-insn',
           f'--start-address={a}', f'--stop-address={b}', str(path)]
    result = {}
    for line in subprocess.check_output(cmd, text=True).splitlines():
        va, sep, op = line.partition(':')
        if sep and va.strip() and all(c in '0123456789abcdef' for c in va.strip()):
            result[int(va, 16)] = ' '.join(op.partition('<')[0].split())
    return result


def leaf(path, a, b):
    ins = disassembly(path, a, b)
    require(a in ins and ins[max(ins)] == 'ret', 'leaf endpoints')
    for op in ins.values():
        require('rip' not in op and 'call' not in op and '(bad)' not in op, 'external reference')
        if op.startswith('j'):
            require(int(op.split()[1], 16) in ins, 'nonlocal or unaligned branch')


def callers(fdes):
    evidence = {}
    for a, b, decode, sort, compact, threshold, ring, tree in CHAINS:
        require(fdes[a]['end'] == b, 'reader extent')
        ops = disassembly(TARGET, a, b)
        for dest in [decode, sort, compact, ring, tree]:
            site, = [ip for ip, op in ops.items() if op == f'call {dest:x}']
            evidence[hex(site)] = ops[site]
        require(ops[threshold] == 'cmp rdx,0x40' and ops[threshold+4].startswith('jbe '), 'threshold')
        for ip in [threshold, threshold+4]:
            evidence[hex(ip)] = ops[ip]
    for a, b, ip in [(0x232b370, 0x232b4d2, 0x232b3e6), (0x2e3c6c0, 0x2e3cb5f, 0x2e3c700)]:
        require(fdes[a]['end'] == b, 'QC caller extent')
        evidence[hex(ip)] = disassembly(TARGET, a, b)[ip]
        require(evidence[hex(ip)] == 'call 2e3c2e0', 'QC call')
    return evidence


def build(folder, rejected=()):
    mutant = bool(rejected)
    env = dict(os.environ, CARGO_HOME=str(folder / 'home'), CARGO_TARGET_DIR=str(folder / 'target'))
    for filename in ['Cargo.toml', 'Cargo.lock', 'main.rs']:
        content = (HERE / filename).read_text()
        if filename == 'Cargo.toml':
            content = content.replace('../../../src/', str(ROOT / 'src') + '/')
        if mutant and filename == 'main.rs':
            content = content.replace('std::mem::swap(later, kept);', '// keep first')
        (folder / filename).write_text(content)
    print(' '.join(CARGO), 'keep-first' if mutant else 'keep-last', flush=True)
    subprocess.run(CARGO, cwd=folder, env=env, check=True)
    exe = folder / 'target/release/certificate-runs'
    data = exe.read_bytes()
    read, _ = image(data, True)
    for body in rejected:
        require(body not in data, 'keep-first retained original code')
    functions = []
    for line in subprocess.check_output(['nm', '-S', exe], text=True).splitlines():
        # With no swap, rustc inlines dedup_by into both compact wrappers.
        if ('7compact17h' in line if mutant else
                '8dedup_by17h' in line and '_ZN5alloc3vec' in line):
            addr, size, kind, name = line.split()
            a, n = int(addr, 16), int(size, 16)
            require(kind.lower() == 't', 'not code')
            body, fde = read(a, a+n)
            if not mutant:
                leaf(exe, a, a+n)
            functions.append((n, name, body, fde))
    print('ELF', sha(data), 'compact sizes' if mutant else 'dedup sizes', sorted(f[0] for f in functions))
    require(len(functions) == 2, 'expected two row specializations')
    return sorted(functions)


def verify(rebuild, write=False):
    print(HERE.name, 'node #115', SHA)
    require('registry+' not in (HERE / 'Cargo.lock').read_text(), 'registry dependency')
    source = {f: sha((HERE / f).read_bytes()) for f in ['Cargo.toml', 'Cargo.lock', 'main.rs']}
    archive = HERE / 'rebuilt.hex'
    records = HERE / 'records.json'
    if rebuild:
        version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
        require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong compiler')
        print(version, subprocess.check_output(['objdump', '--version'], text=True).splitlines()[0])
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            funcs = build(Path(first))
            require(funcs == build(Path(second)), 'non-deterministic symbol or FDE')
            changed = build(Path(second), rejected=[f[2] for f in funcs])
            require(all(m[2] != f[2] for m in changed for f in funcs), 'keep-first accepted')
        blob = b''.join(f[2] for f in funcs)
        symbols = [dict(name=name, length=n, fde=fde) for n, name, _, fde in funcs]
    else:
        blob = bytes.fromhex(archive.read_text())
        symbols = json.loads(records.read_text())['compiled']
    data = TARGET.read_bytes()
    require(sha(data) == SHA, 'target digest')
    read, fdes = image(data, False)
    out = dict(target_sha256=SHA, source=source, compiled=symbols, calls=callers(fdes), windows=[])
    offset = 0
    for (a, b), symbol in zip(RANGES, symbols, strict=True):
        target, fde = read(a, b)
        leaf(TARGET, a, b)
        raw = blob[offset:offset+symbol['length']]
        compare(target, raw)
        for i in range(len(raw)):
            changed = bytearray(raw)
            changed[i] ^= 1
            try:
                compare(target, changed)
            except ValueError:
                continue
            raise ValueError('mutation accepted')
        out['windows'].append(dict(fde=fde, offset=offset, raw_equal=len(raw), sha256=sha(raw),
                                   mutations_rejected=len(raw), masks=[], relocations=[]))
        offset += len(raw)
        print(hex(a), hex(b), len(raw), 'equal, mutations rejected', len(raw), sha(raw))
    require(offset == len(blob), 'unconsumed bytes')
    if write and rebuild:
        archive.write_text(blob.hex() + '\n')
        records.write_text(json.dumps(out, indent=2, sort_keys=True) + '\n')
    compare(bytes.fromhex(archive.read_text()), blob)
    retained = json.loads(records.read_text())
    # Cargo path dependencies can change Rust's disambiguator across checkouts.
    # Require identical symbols within each build pair and compare all other
    # fields, including full FDE coordinates, against the saved pair.
    for expected, actual in zip(retained['compiled'], symbols, strict=True):
        prefix = '_ZN5alloc3vec16Vec$LT$T$C$A$GT$8dedup_by'
        for name in (expected['name'], actual['name']):
            require(re.fullmatch(re.escape(prefix) + r'17h[0-9a-f]{16}E', name), 'wrong symbol')
        expected['name'] = actual['name']
    require(retained == out, 'record drift')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    verify(args.rebuild, args.write)

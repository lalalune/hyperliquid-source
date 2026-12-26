#!/usr/bin/env python3
"""RE-001 #3914. Rebuild the largest amount of a lending change and compare it with node #115. MIT.

verify.py           rebuild twice, run the tests, compare, and require the saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect, hashlib, io, json, os, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRIPLE = 'x86_64-unknown-linux-gnu'
CARGO = ['cargo', '+1.95.0']
BUILD = ['build', '--release', '--offline', '--locked', '--target', TRIPLE]
FLAGS = '-Csave-temps -Clinker=true'
BUILDS = ('harness',)
# role, address, build, part of the symbol
WINDOWS = [
    ('max-amount-a', 0x2bba100, 'harness', '10max_amount17h'),
    ('max-amount-b', 0x548f430, 'harness', '10max_amount17h'),
]
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + str(why))


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        need(sha(self.data) == SHA, 'node digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.secs = [s for s in self.elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        self.hdr = hdr['sh_addr']
        raw = hdr.data()
        n = struct.unpack_from('<I', raw, 8)[0]
        rows = [struct.unpack_from('<ii', raw, 12 + 8 * i) for i in range(n)]
        self.starts = [self.hdr + a for a, _ in rows]
        self.fdes = [self.hdr + b for _, b in rows]
        rel = self.elf.get_section_by_name('.rela.dyn').data()
        self.slots = {off: add for off, info, add in struct.iter_unpack('<QQq', rel) if info == 8}

    def read(self, va, n):
        for s in self.secs:
            if s['sh_addr'] <= va and va + n <= s['sh_addr'] + s['sh_size']:
                return self.data[s['sh_offset'] + va - s['sh_addr']:][:n]
        need(False, f'unmapped {va:#x}')

    def fde(self, start):
        i = bisect.bisect_left(self.starts, start)
        need(i < len(self.starts) and self.starts[i] == start, f'no FDE at {start:#x}')
        f = self.fdes[i]
        size, = struct.unpack('<i', self.read(f + 12, 4))
        cie = f + 4 - struct.unpack('<i', self.read(f + 4, 4))[0]
        aug = self.read(cie + 9, 8).split(b'\0')[0]
        lsda = f + 17 + struct.unpack('<i', self.read(f + 17, 4))[0] if b'L' in aug else None
        return dict(start=start, end=start + size, fde=f, cie=cie, lsda=lsda)


class Objects:
    def __init__(self, blobs):
        self.fn = {}
        for blob in blobs.values():
            e = ELFFile(io.BytesIO(blob))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    self.fn.setdefault(s.name, (e, s))

    def get(self, name):
        """Code, relocations [(offset, kind, addend, name, symbol)] and exception table of one function."""
        e, s = self.fn[name]
        sec = e.get_section(s['st_shndx'])
        need(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'one function per section: ' + name)
        syms = e.get_section_by_name('.symtab')
        r = e.get_section_by_name('.rela' + sec.name)
        rel = []
        for x in r.iter_relocations() if r else ():
            y = syms.get_symbol(x['r_info_sym'])
            label = y.name or e.get_section(y['st_shndx']).name.removeprefix('.text.')
            rel.append((x['r_offset'], x['r_info_type'], x['r_addend'], label, y))
        lsda = e.get_section_by_name('.gcc_except_table.' + name)
        return e, sec.data(), rel, lsda.data() if lsda else b''


def cargo(d, words, **env):
    shutil.copytree(HERE / 'harness', Path(d) / 'h')
    return subprocess.run(CARGO + words, cwd=Path(d) / 'h', check=True, text=True, capture_output=True,
                          env=dict(os.environ, CARGO_TARGET_DIR=str(Path(d) / 't'), CARGO_INCREMENTAL='0', **env)).stdout


def build(name):
    with tempfile.TemporaryDirectory() as d:
        cargo(d, BUILD, RUSTFLAGS=FLAGS)
        out = Path(d) / 't' / TRIPLE / 'release/deps'
        return {p.name: p.read_bytes() for p in sorted(out.glob('bin-*.rcgu.o'))}


def tests():
    with tempfile.TemporaryDirectory() as d:
        out = cargo(d, ['test', '--offline', '--locked', '-p', 'l1', '--lib'])
        return next(l for l in out.splitlines() if l.startswith('test result: ok.')).split(';')[0]


def jump_table(e, y, name):
    """The entries of the function's only jump table, as offsets inside the function."""
    sec, syms = e.get_section(y['st_shndx']), e.get_section_by_name('.symtab')
    out = []
    for i, x in enumerate(e.get_section_by_name('.rela' + sec.name).iter_relocations()):
        t = syms.get_symbol(x['r_info_sym'])
        need(x['r_offset'] == 4 * i and x['r_info_type'] == 2 and e.get_section(t['st_shndx']).name == '.text.' + name, 'jump table entry')
        out.append(t['st_value'] + x['r_addend'] - x['r_offset'])
    need(4 * len(out) == sec.data_size, 'jump table size')
    return out


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


EXPECTED_OFFLINE_LOG_EXACT = ['tests l1 test result: ok. 4 passed', '1 builds, each made twice: 43 identical objects', '0x2bba100 max-amount-a: 3191 bytes, raw-equal 3073, outside fields 3067/3067, 31 operands, exception table none in both, 3067 bit flips rejected', '  +0x096 -> 0x35bf460 callee 146/146 bytes, equal outside fields', '  +0x0e6 -> 0x24ccac0 callee 284/284 bytes, equal outside fields', '  +0x130 -> 0x4556410 callee 308/308 bytes, equal outside fields', '  +0x274 -> 0x4217e60 callee 91/299 bytes, different', '  +0x2d6 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x301 -> 0x2bbc750 callee 3059/2387 bytes, different', '  +0x359 -> 0x35bf460 callee 146/146 bytes, equal outside fields', '  +0x395 -> 0x60921c jump table, 4 entries equal', '  +0x3df -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x416 -> 0x4556410 callee 308/308 bytes, equal outside fields', '  +0x462 -> 0x60921c jump table, 4 entries equal', '  +0x53f -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x639 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x689 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x6c8 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x70a -> 0x4217e60 callee 91/299 bytes, different', '  +0x748 -> 0x2bbc750 callee 3059/2387 bytes, different', '  +0x7b0 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x7ea -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x870 -> 0x64e7848 GOT slot, RELATIVE 0x36a0fe0', '  +0x8dd -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x947 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x9b3 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xa0e -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xa6f -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xae4 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xb7a -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xbab -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xc1f -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xc4b -> 0x6487478 data operand, not compared', '  +0xc59 -> 0x64e4ea8 GOT slot, RELATIVE 0x4524e40', '0x548f430 max-amount-b: 3191 bytes, raw-equal 3075, outside fields 3067/3067, 31 operands, exception table none in both, 3067 bit flips rejected', '  +0x096 -> 0x35bf460 callee 146/146 bytes, equal outside fields', '  +0x0e6 -> 0x57f7da0 callee 284/284 bytes, equal outside fields', '  +0x130 -> 0x4556410 callee 308/308 bytes, equal outside fields', '  +0x274 -> 0x4217e60 callee 91/299 bytes, different', '  +0x2d6 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x301 -> 0x5494720 callee 3059/2387 bytes, different', '  +0x359 -> 0x35bf460 callee 146/146 bytes, equal outside fields', '  +0x395 -> 0x92656c jump table, 4 entries equal', '  +0x3df -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x416 -> 0x4556410 callee 308/308 bytes, equal outside fields', '  +0x462 -> 0x92656c jump table, 4 entries equal', '  +0x53f -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x639 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x689 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x6c8 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x70a -> 0x4217e60 callee 91/299 bytes, different', '  +0x748 -> 0x5494720 callee 3059/2387 bytes, different', '  +0x7b0 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x7ea -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x870 -> 0x64e7848 GOT slot, RELATIVE 0x36a0fe0', '  +0x8dd -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x947 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0x9b3 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xa0e -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xa6f -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xae4 -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xb7a -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xbab -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xc1f -> 0x64dfaf8 GOT slot, RELATIVE 0x63efec0', '  +0xc4b -> 0x6487478 data operand, not compared', '  +0xc59 -> 0x64e4ea8 GOT slot, RELATIVE 0x4524e40', 'packet reproduced']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = Node()
    print('tests l1', tests())
    one, two = ({n: build(n) for n in BUILDS} for _ in range(2))
    digest = lambda r: {(n, k): sha(v) for n, o in r.items() for k, v in o.items()}
    need(digest(one) == digest(two), 'two builds differ')
    print(f'{len(BUILDS)} builds, each made twice: {len(digest(one))} identical objects')
    objs = {n: Objects(o) for n, o in one.items()}
    records, bodies = [], bytearray()
    for role, va, which, needle in WINDOWS:
        obj = objs[which]
        frame = node.fde(va)
        target = node.read(va, frame['end'] - va)
        fits = []
        for name in sorted(n for n in obj.fn if needle in n):
            _, code, rel, lsda = obj.get(name)
            got = compare(code, target, fields(rel)) if len(code) == len(target) else None
            if got and got['relocation_qualified']:
                fits.append((name, code, rel, lsda, got))
        need(fits, role + ' has no equal function')
        need(len({(c, json.dumps(fields(r))) for _, c, r, _, _ in fits}) == 1, role + ' is ambiguous')
        name, code, rel, lsda, got = fits[0]
        e = obj.get(name)[0]
        need(bool(lsda) == bool(frame['lsda']), role + ' exception table presence')
        need(not lsda or lsda == node.read(frame['lsda'], len(lsda)), role + ' exception table')
        rows, seen = [], {}
        for o, k, a, sym, y in rel:
            need(k in (2, 4, 9) and code[o:o + 4] == bytes(4), 'operand kind')
            dest = va + o - a + struct.unpack('<i', target[o:o + 4])[0]
            row = dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest)
            need(seen.setdefault(sym, dest) == dest or sym.startswith(('.L', '.rodata', '.data')), 'one target per symbol: ' + sym)
            if k == 9:
                row['check'] = f'GOT slot, RELATIVE {node.slots[dest]:#x}' if dest in node.slots else 'GOT slot, imported'
            elif k == 4 and sym in obj.fn:
                _, body, r2, _ = obj.get(sym)
                if dest in node.starts:
                    h = node.fde(dest)
                    tb = node.read(dest, h['end'] - dest)
                    same = len(body) == len(tb) and (compare(body, tb, fields(r2))['relocation_qualified'] if r2 else body == tb)
                    row['check'] = f'callee {len(body)}/{len(tb)} bytes, ' + ('equal outside fields' if same else 'different')
                else:
                    row['check'] = 'callee without its own FDE'
            elif k == 4:
                row['check'] = 'external callee, not compared'
            elif y['st_shndx'] != 'SHN_UNDEF' and e.get_section(y['st_shndx']).name == '.rodata.' + name:
                want = jump_table(e, y, name)
                have = [dest + v - va for v in struct.unpack(f'<{len(want)}i', node.read(dest, 4 * len(want)))]
                need(a == -4 and have == want, role + ' jump table')
                row['check'] = f'jump table, {len(want)} entries equal'
            else:
                row['check'] = 'data operand, not compared'
            rows.append(row)
        shared = {}
        for sym, dest in seen.items():
            shared.setdefault(dest, []).append(sym)
        for dest, names in shared.items():
            need(len({(obj.get(n)[1], json.dumps(fields(obj.get(n)[2]))) for n in names}) == 1 if len(names) > 1 else True,
                 role + ': two different symbols share a target')
            for r in rows:
                if r['target_destination'] == dest and len(names) > 1:
                    r['check'] += ', two equal bodies share it'
        mask = {o + i for o, *_ in rel for i in range(4)}
        rejected = 0
        for i in range(len(code)):
            if i not in mask:
                bad = bytearray(code)
                bad[i] ^= 1
                rejected += not compare(bytes(bad), target, fields(rel))['relocation_qualified']
        need(rejected == len(code) - len(mask), 'bit-flip controls')
        records.append(dict(role=role, start=va, end=frame['end'], frame=frame, build=which, symbol=name,
                            source_offset=len(bodies), source_body_sha256=sha(code), target_body_sha256=sha(target),
                            lsda_bytes=len(lsda), relocations=rows,
                            comparison={k: v for k, v in got.items() if not k.endswith('offsets')}))
        bodies += code
        print(f"{va:#x} {role}: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, outside fields "
              f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, {len(rel)} operands, "
              f"exception table {f'{len(lsda)} bytes equal' if lsda else 'none in both'}, {rejected} bit flips rejected")
        for r in rows:
            print(f"  +{r['offset']:#05x} -> {r['target_destination']:#x} {r['check']}")
    inputs = sorted(p for p in (HERE / 'harness').rglob('*') if p.is_file())
    doc = json.dumps(dict(node_sha256=SHA, build=f'RUSTFLAGS="{FLAGS}" ' + ' '.join(CARGO + BUILD), records=records,
                          inputs={p.relative_to(HERE / 'harness').as_posix(): sha(p.read_bytes()) for p in inputs}),
                     indent=1).encode() + b'\n'
    for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, name + ' not reproduced')
    print('packet reproduced')


if __name__ == '__main__':
    main()

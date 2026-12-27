#!/usr/bin/env python3
"""RE-001 #3914. Rebuild the Hyperliquidity seed function and compare it with node #115. MIT.

verify.py           rebuild twice, compare, and require the saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect, hashlib, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUSTC = ['rustc', '+1.95.0', '--target', 'x86_64-unknown-linux-gnu', '--edition=2024', '-Copt-level=3',
         '-Ccodegen-units=16', '-Coverflow-checks=yes']
LIB = ['-Clinker-plugin-lto', '--crate-type=rlib', '--crate-name=l1', 'seed.rs']
# The linker is never run: the object files after ThinLTO are compared.
BIN = ['-Clto=thin', '-Csave-temps', '-Clinker=true', '--crate-name=main', '--extern', 'l1=libl1.rlib', 'main.rs']
# role, address, part of the symbol
WINDOWS = [('seed', 0x38bc000, 'Hyperliquidity4seed')]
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

    def offset(self, va):
        return next(s['sh_offset'] + va - s['sh_addr'] for s in self.secs if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size'])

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


def stage(d):
    for f in (HERE / 'harness').iterdir():
        (Path(d) / f.name).write_bytes(f.read_bytes())


def build():
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        for args in (LIB, BIN):
            subprocess.run(RUSTC + args, cwd=d, check=True, env=dict(os.environ, TMPDIR=d), stderr=subprocess.DEVNULL)
        return {p.name: p.read_bytes() for p in sorted(Path(d).glob('main.*.rcgu.o'))}


def data_check(node, y, dest, e):
    """Compare the bytes of a read-only constant that holds no address itself."""
    if y['st_shndx'] == 'SHN_UNDEF':
        return 'external data, not compared'
    sec = e.get_section(y['st_shndx'])
    if not sec.name.startswith('.rodata'):
        return f'{sec.name.split(".L")[0].split("._ZN")[0].rstrip(".")} operand, not compared'
    if e.get_section_by_name('.rela' + sec.name):
        return 'constant with addresses, not compared'
    n = y['st_size'] or sec['sh_entsize'] or (sec.data_size if y['st_value'] == 0 else 0)
    need(n, 'constant of unknown size')
    own = sec.data()[y['st_value']:y['st_value'] + n]
    need(own == node.read(dest, n), f'constant at {dest:#x}: {own!r} {node.read(dest, n)!r} {sec.name}')
    return f'constant, {n} bytes equal'


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


EXPECTED_OFFLINE_LOG_EXACT = ['built twice: 37 identical objects', '0x38bc000 seed: 2705 bytes, raw-equal 2442, outside fields 2429/2429, 69 operands, exception table 52 bytes equal, 2429 bit flips rejected', '  +0x048 -> 0x7a0899 constant, 30 bytes equal', '  +0x068 -> 0x7a0877 constant, 34 bytes equal', '  +0x119 -> 0x455be80 callee 5/284 bytes, different', '  +0x187 -> 0x4716cc0 callee 30/205 bytes, different', '  +0x190 -> 0x64fd958 .data operand, not compared', '  +0x1a2 -> 0x64fd958 .data operand, not compared', '  +0x26a -> 0x64f01c0 .data operand, not compared', '  +0x277 -> 0x7a085a constant, 29 bytes equal', '  +0x286 -> 0x64f01c0 .data operand, not compared', '  +0x29c -> 0x64f01c0 .data operand, not compared', '  +0x2a3 -> 0x63fe250 .data.rel.ro operand, not compared', '  +0x2aa -> 0x63fe278 .data.rel.ro operand, not compared', '  +0x2ba -> 0x64df9f0 GOT slot, RELATIVE 0x5c87d50', '  +0x2cc -> 0x45584b0 callee 5/289 bytes, different', '  +0x375 -> 0x64e0b20 GOT slot, RELATIVE 0x1560a40', '  +0x382 -> 0x7a080a constant, 43 bytes equal', '  +0x395 -> 0x7a0835 constant, 37 bytes equal', '  +0x3d7 -> 0x3cc62f0 callee 288/234 bytes, different', '  +0x3ef -> 0x7a07cc constant, 29 bytes equal', '  +0x3f7 -> 0x64e0b20 GOT slot, RELATIVE 0x1560a40', '  +0x404 -> 0x7a07e9 constant, 33 bytes equal', '  +0x436 -> 0x4592b0 constant, 8 bytes equal', '  +0x43e -> 0x459390 constant, 8 bytes equal', '  +0x478 -> 0x64e7858 GOT slot, RELATIVE 0x63f08e0', '  +0x4b3 -> 0x459090 constant, 8 bytes equal', '  +0x4c5 -> 0x459090 constant, 8 bytes equal', '  +0x4dd -> 0x459360 constant, 8 bytes equal', '  +0x4fe -> 0x458d58 constant, 8 bytes equal', '  +0x51c -> 0x7a07a8 constant, 36 bytes equal', '  +0x5a6 -> 0x64e4ed8 GOT slot, RELATIVE 0x3c4b1a0', '  +0x5d6 -> 0x38bddf0 callee 550/569 bytes, different', '  +0x622 -> 0x7a075d constant, 39 bytes equal', '  +0x654 -> 0x64f01c0 .data operand, not compared', '  +0x691 -> 0x3cd82a0 callee 769/1632 bytes, different', '  +0x6b9 -> 0x64df4a0 GOT slot, RELATIVE 0x635de30', '  +0x6d2 -> 0x7a0642 constant, 30 bytes equal', '  +0x6e3 -> 0x64e0b20 GOT slot, RELATIVE 0x1560a40', '  +0x6f6 -> 0x64e4ed8 GOT slot, RELATIVE 0x3c4b1a0', '  +0x6fd -> 0x7a0784 constant, 36 bytes equal', '  +0x709 -> 0x64fd958 .data operand, not compared', '  +0x725 -> 0x64fd958 .data operand, not compared', '  +0x72c -> 0x6476b20 .data.rel.ro operand, not compared', '  +0x733 -> 0x6476b48 .data.rel.ro operand, not compared', '  +0x743 -> 0x64df9f0 GOT slot, RELATIVE 0x5c87d50', '  +0x7be -> 0x7a06c7 constant, 31 bytes equal', '  +0x82e -> 0x3be2a50 callee 281/807 bytes, different', '  +0x874 -> 0x434f660 callee 302/297 bytes, different', '  +0x887 -> 0x38bcaa0 callee 188/212 bytes, different', '  +0x8ce -> 0x7a06e6 constant, 119 bytes equal', '  +0x8d7 -> 0x7a0660 constant, 59 bytes equal', '  +0x8fe -> 0x64df4a0 GOT slot, RELATIVE 0x635de30', '  +0x931 -> 0x38bcb80 callee 110/110 bytes, different', '  +0x97d -> 0x64f01c0 .data operand, not compared', '  +0x98c -> 0x64f01c0 .data operand, not compared', '  +0x9a2 -> 0x64f01c0 .data operand, not compared', '  +0x9a9 -> 0x63fe250 .data.rel.ro operand, not compared', '  +0x9b0 -> 0x63fe278 .data.rel.ro operand, not compared', '  +0x9c0 -> 0x64df9f0 GOT slot, RELATIVE 0x5c87d50', '  +0x9df -> 0x64e0b20 GOT slot, RELATIVE 0x1560a40', '  +0x9fe -> 0x64df4a0 GOT slot, RELATIVE 0x635de30', '  +0xa0b -> 0x7a069b constant, 44 bytes equal', '  +0xa17 -> 0x646e470 .data.rel.ro operand, not compared', '  +0xa20 -> 0x64df620 GOT slot, RELATIVE 0x1680cbf', '  +0xa27 -> 0x64768d8 external data, not compared', '  +0xa2d -> 0x64df830 GOT slot, RELATIVE 0x1680c10', '  +0xa42 -> 0x646e4c8 .data.rel.ro operand, not compared', '  +0xa48 -> 0x64df830 GOT slot, RELATIVE 0x1680c10', '  +0xa85 -> 0x64df4a0 GOT slot, RELATIVE 0x635de30', '  +0xa8d -> 0x63f0a50 external callee, not compared', 'packet reproduced']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = Node()
    one, two = build(), build()
    digest = lambda r: {k: sha(v) for k, v in r.items()}
    need(digest(one) == digest(two), 'two builds differ')
    print(f'built twice: {len(one)} identical objects')
    obj = Objects(one)
    records, bodies = [], bytearray()
    for role, va, needle in WINDOWS:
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
        need(bool(lsda) == bool(frame['lsda']), role + ' exception table presence')
        need(not lsda or lsda == node.read(frame['lsda'], len(lsda)), role + ' exception table')
        rows, seen = [], {}
        for o, k, a, sym, y in rel:
            need(k in (2, 4, 9, 41, 42) and code[o:o + 4] == bytes(4), 'operand kind')
            dest = va + o - a + struct.unpack('<i', target[o:o + 4])[0]
            row = dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest)
            need(seen.setdefault(sym, dest) == dest or sym.startswith(('.L', '.rodata', '.data')), 'one target per symbol: ' + sym)
            if k in (9, 41, 42):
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
            else:
                row['check'] = data_check(node, y, dest, obj.fn[name][0])
            rows.append(row)
        need(len(set(seen.values())) == len(seen), role + ': two symbols share a target')
        mask = {o + i for o, *_ in rel for i in range(4)}
        rejected = 0
        for i in range(len(code)):
            if i not in mask:
                bad = bytearray(code)
                bad[i] ^= 1
                rejected += not compare(bytes(bad), target, fields(rel))['relocation_qualified']
        need(rejected == len(code) - len(mask), 'bit-flip controls')
        records.append(dict(role=role, start=va, end=frame['end'], file_offset=node.offset(va), frame=frame, symbol=name,
                            source_offset=len(bodies), source_body_sha256=sha(code), target_body_sha256=sha(target),
                            lsda_bytes=len(lsda), relocations=rows,
                            comparison={k: v for k, v in got.items() if not k.endswith('offsets')}))
        bodies += code
        print(f"{va:#x} {role}: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, outside fields "
              f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, {len(rel)} operands, "
              f"exception table {f'{len(lsda)} bytes equal' if lsda else 'none in both'}, {rejected} bit flips rejected")
        for r in rows:
            print(f"  +{r['offset']:#05x} -> {r['target_destination']:#x} {r['check']}")
    doc = json.dumps(dict(node_sha256=SHA, build=[' '.join(RUSTC + a) for a in (LIB, BIN)], records=records,
                          inputs={f.name: sha(f.read_bytes()) for f in sorted((HERE / 'harness').iterdir())}),
                     indent=1).encode() + b'\n'
    for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, name + ' not reproduced')
    print('packet reproduced')


if __name__ == '__main__':
    main()

import re
import hashlib
#!/usr/bin/env python3
"""RE-001 #3914. Rebuild the three attempts of a lending change with caps and compare them with node #115. MIT.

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
FLAGS = '-Cllvm-args=-import-instr-limit=50'
BUILDS = {'apart': ['--features', 'hl_l1/apart'], 'inlined': []}
# role, address, build, part of the symbol
WINDOWS = [
    ('attempts-apart', 0x2bb68e0, 'apart', '8attempts8attempts17h'),
    ('attempts-inlined', 0x5490660, 'inlined', '8attempts8simulate17h'),
]
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + str(why))


def instructions(record):
    """Call-frame instructions of one FDE record: length, CIE, start, size, augmentation, instructions, padding."""
    need(record[16] < 128, 'augmentation length')
    return record[17 + record[16]:].rstrip(b'\0')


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
        syms = self.elf.get_section_by_name('.dynsym')
        self.imports = {off: syms.get_symbol(info >> 32).name for off, info, _ in struct.iter_unpack('<QQq', rel) if info & 0xffffffff == 6}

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

    def unwind(self, f):
        """Call-frame instructions of the FDE at f, without padding."""
        size, = struct.unpack('<I', self.read(f, 4))
        return instructions(self.read(f, 4 + size))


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


    def unwind(self, name):
        e, s = self.fn[name]
        eh, syms = e.get_section_by_name('.eh_frame'), e.get_section_by_name('.symtab')
        for x in e.get_section_by_name('.rela.eh_frame').iter_relocations():
            y = syms.get_symbol(x['r_info_sym'])
            at = x['r_offset'] - 8
            if y['st_shndx'] == s['st_shndx'] and struct.unpack_from('<I', eh.data(), at + 12)[0] == s['st_size']:
                return instructions(eh.data()[at:at + 4 + struct.unpack_from('<I', eh.data(), at)[0]])
        need(False, 'no FDE for ' + name)

    def location(self, e, y):
        """File, line and column of a panic Location constant, or None."""
        sec, syms = e.get_section(y['st_shndx']), e.get_section_by_name('.symtab')
        r = e.get_section_by_name('.rela' + sec.name)
        if sec.data_size != 24 or not r or r.num_relocations() != 1:
            return None
        x = r.get_relocation(0)
        t = syms.get_symbol(x['r_info_sym'])
        size, line, column = struct.unpack_from('<QII', sec.data(), 8)
        text = e.get_section(t['st_shndx']).data()[t['st_value'] + x['r_addend']:]
        return text[:size], line, column


def cargo(d, words, **env):
    shutil.copytree(HERE / 'harness', Path(d) / 'h')
    return subprocess.run(CARGO + words, cwd=Path(d) / 'h', check=True, text=True, capture_output=True,
                          env=dict(os.environ, CARGO_TARGET_DIR=str(Path(d) / 't'), CARGO_INCREMENTAL='0', **env)).stdout


def build(name):
    with tempfile.TemporaryDirectory() as d:
        d = Path(d).resolve()
        cargo(d, BUILD + BUILDS[name], RUSTFLAGS=FLAGS, OBJECTS=str(d / 'o'),
              CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(d / 'h/collect-objects.sh'))
        objects = {p.name: p.read_bytes() for p in sorted((d / 'o').glob('*.rcgu.o'))}
        return {n: b for n, b in objects.items() if '.hl_l1-' in n or '.base-' in n}


def tests():
    with tempfile.TemporaryDirectory() as d:
        out = cargo(d, ['test', '--offline', '--locked', '-p', 'hl_l1', '--lib'])
        return next(l for l in out.splitlines() if l.startswith('test result: ok.')).split(';')[0]


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


def main():
    check_manifest()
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
        need(obj.unwind(name) == node.unwind(frame['fde']), role + ' unwind instructions')
        rows, seen = [], {}
        for o, k, a, sym, y in rel:
            need(k in (2, 4, 9) and code[o:o + 4] == bytes(4), 'operand kind')
            dest = va + o - a + struct.unpack('<i', target[o:o + 4])[0]
            row = dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest)
            need(seen.setdefault(sym, dest) == dest or sym.startswith(('.L', '.rodata', '.data')), 'one target per symbol: ' + sym)
            if k == 9:
                if dest in node.imports:
                    need(node.imports[dest] == sym, f'import {node.imports[dest]} is not {sym}')
                    row['check'] = 'GOT slot, import with the same name'
                else:
                    row['check'] = f'GOT slot, RELATIVE {node.slots[dest]:#x}'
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
            elif k == 2 and obj.location(e, y):
                text, line, column = obj.location(e, y)
                need(a == -4, 'Location operand')
                size, tline, tcolumn = struct.unpack_from('<QII', node.read(dest, 24), 8)
                have = node.read(node.slots[dest], size), tline, tcolumn
                need(have == (text, line, column), f'{role} Location {have} is not {(text, line, column)}')
                row['check'] = f'Location equal: {text.decode()}:{line}:{column}'
            elif k == 2 and e.get_section(y['st_shndx']).name.startswith('.rodata.cst'):
                sec = e.get_section(y['st_shndx'])
                have = sec.data()[y['st_value']:y['st_value'] + sec['sh_entsize']]
                need(have == node.read(dest, len(have)), f'{role} constant at {dest:#x}')
                row['check'] = f'constant of {len(have)} bytes equal: {have.hex()}'
            else:
                need(False, 'operand without a check')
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
                            lsda_bytes=len(lsda), unwind_instructions=obj.unwind(name).hex(), relocations=rows,
                            comparison={k: v for k, v in got.items() if not k.endswith('offsets')}))
        bodies += code
        print(f"{va:#x} {role}: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, outside fields "
              f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, {len(rel)} operands, "
              f"exception table {f'{len(lsda)} bytes equal' if lsda else 'none in both'}, "
              f"{len(obj.unwind(name))} bytes of unwind instructions equal, {rejected} bit flips rejected")
        for r in rows:
            print(f"  +{r['offset']:#05x} -> {r['target_destination']:#x} {r['check']}")
    inputs = sorted(p for p in (HERE / 'harness').rglob('*') if p.is_file())
    doc = json.dumps(dict(node_sha256=SHA, builds={n: f'RUSTFLAGS="{FLAGS}" ' + ' '.join(CARGO + BUILD + w) for n, w in BUILDS.items()}, records=records,
                          inputs={p.relative_to(HERE / 'harness').as_posix(): sha(p.read_bytes()) for p in inputs}),
                     indent=1).encode() + b'\n'
    for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, name + ' not reproduced')
    print('packet reproduced')


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == '__main__':
    main()

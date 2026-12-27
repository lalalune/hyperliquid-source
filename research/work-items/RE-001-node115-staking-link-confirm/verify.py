#!/usr/bin/env python3
"""RE-008 #3928. Rebuild the step in which a staking user confirms a link and compare it with node #115. MIT.

verify.py           rebuild twice, run the tests, compare, and require the saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect, hashlib, io, json, os, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
from unwind_registry import frame_digest, frame_sizes  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUSTC = ['rustc', '+1.95.0', '--edition=2024']
TARGET = ['--target', 'x86_64-unknown-linux-gnu', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings']
# address, role, part of the symbol
WINDOWS = [
    (0x469fe90, 'link-confirm', 'LinkTracker7confirm'),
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
        self.fn, self.data = {}, []
        for blob in blobs.values():
            e = ELFFile(io.BytesIO(blob))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    self.fn.setdefault(s.name, (e, s))
                elif s['st_info']['type'] == 'STT_OBJECT' and s['st_size'] and s['st_shndx'] != 'SHN_UNDEF':
                    self.data.append((e, s))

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


def data_check(obj, node, dest, entry, width):
    """Compare the constant behind a data operand with the node; a record with pointers is only named."""
    e, y = entry
    if y['st_shndx'] == 'SHN_UNDEF':
        e, y = next(((e2, s2) for e2, s2 in obj.data if s2.name == y.name), (None, None))
        if e is None:
            return 'data operand of another crate, not compared'
    sec = e.get_section(y['st_shndx'])
    at = y['st_value']
    if e.get_section_by_name('.rela' + sec.name):
        return 'record with pointers, not compared'
    ours = sec.data()[at:at + (y['st_size'] or (width if '.cst' in sec.name else sec.data_size))]
    need(ours and ours == node.read(dest, len(ours)), f'constant at {dest:#x}')
    return f'constant, {len(ours)} bytes equal'


def stage(d):
    for f in (HERE / 'harness').iterdir():
        (Path(d) / f.name).write_bytes(f.read_bytes())


def build():
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        flags = RUSTC + TARGET
        for args in (['-Ccodegen-units=16', '-Clinker-plugin-lto', '--crate-type=rlib', 'l1.rs'],
                     ['-Ccodegen-units=16', '-L', '.', '--extern', 'l1=libl1.rlib', '--crate-name=m', '-Clto=thin',
                      '-Csave-temps', '-Clinker=true', 'driver.rs']):
            subprocess.run(flags + args, cwd=d, check=True, env=dict(os.environ, TMPDIR=d), stderr=subprocess.DEVNULL)
        return {p.name: p.read_bytes() for p in sorted(Path(d).glob('m.l1.*.rcgu.o'))}


def tests():
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        subprocess.run(RUSTC + ['-O', '-Awarnings', '-Coverflow-checks=yes', '--test', 'l1.rs', '-o', 'tests'], cwd=d,
                       check=True, stderr=subprocess.DEVNULL)
        out = subprocess.run(['./tests'], cwd=d, check=True, capture_output=True, text=True).stdout
        return next(l for l in out.splitlines() if l.startswith('test result: ok.')).split(';')[0]


def unwind(blobs, name, image, va):
    """Registry verdict of the compiled unwind record of one function."""
    want = image.frame(va)
    for blob in blobs.values():
        obj = uc.Object(blob)
        for f in obj.functions():
            if name in f[0]:
                got = obj.frame(f[1], f[2])
                need(not uc.differences(got, want), 'unwind record: ' + str(uc.differences(got, want)))
                fde, table = frame_sizes(want)
                return dict(result='equal', record=frame_digest(got), fde_bytes=fde, lsda_bytes=table)
    need(False, 'no unwind record for ' + name)


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: aarch64-apple-darwin', 'release: 1.95.0', 'LLVM version: 22.1.2', 'tests test result: ok. 5 passed', 'made twice: 16 identical objects', '0x469fe90 link-confirm: 1114 bytes, raw-equal 1050, outside fields 1050/1050, 16 operands, exception table none in both, 1050 bit flips rejected', '  +0x060 -> 0x64dfb50 GOT slot, imported', '  +0x124 -> 0x4559130 callee 571/571 bytes, equal outside fields', '  +0x1c3 -> 0x64df480 GOT slot, RELATIVE 0x6355830', '  +0x1d3 -> 0x7db46e constant, 45 bytes equal', '  +0x1de -> 0x7db46e constant, 45 bytes equal', '  +0x1e9 -> 0x7db46e constant, 45 bytes equal', '  +0x266 -> 0x64dfb50 GOT slot, imported', '  +0x31a -> 0x4559130 callee 571/571 bytes, equal outside fields', '  +0x361 -> 0x64df480 GOT slot, RELATIVE 0x6355830', '  +0x371 -> 0x7db418 constant, 43 bytes equal', '  +0x37c -> 0x7db418 constant, 43 bytes equal', '  +0x387 -> 0x7db418 constant, 43 bytes equal', '  +0x3f9 -> 0x3ce1080 callee 1325/1325 bytes, equal outside fields', '  +0x427 -> 0x3ce1080 callee 1325/1325 bytes, equal outside fields', '  +0x446 -> 0x64df498 GOT slot, RELATIVE 0x141e264', '  +0x456 -> 0x64df498 GOT slot, RELATIVE 0x141e264', 'packet reproduced']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = Node()
    image = uc.load_target()
    print('tests', tests())
    with ThreadPoolExecutor(2) as ex:
        one, two = ex.submit(build), ex.submit(build)
        one, two = one.result(), two.result()
    need(one and one == two, 'two builds differ')
    print(f'made twice: {len(one)} identical objects')
    obj = Objects(one)
    records, bodies = [], bytearray()
    for va, role, needle in WINDOWS:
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
            else:
                row['check'] = data_check(obj, node, dest, (obj.fn[name][0], y), 16)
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
        records.append(dict(role=role, start=va, end=frame['end'], frame=frame, unwind=unwind(one, name, image, va), symbol=name,
                            source_offset=len(bodies), source_body_sha256=sha(code), target_body_sha256=sha(target),
                            lsda_bytes=len(lsda), relocations=rows,
                            comparison={k: v for k, v in got.items() if not k.endswith('offsets')}))
        bodies += code
        print(f"{va:#x} {role}: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, outside fields "
              f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, {len(rel)} operands, "
              f"exception table {f'{len(lsda)} bytes equal' if lsda else 'none in both'}, {rejected} bit flips rejected")
        for r in rows:
            print(f"  +{r['offset']:#05x} -> {r['target_destination']:#x} {r['check']}")
    doc = json.dumps(dict(node_sha256=SHA, build=' '.join(RUSTC + TARGET), records=records,
                          inputs={f.name: sha(f.read_bytes()) for f in sorted((HERE / 'harness').iterdir())}),
                     indent=1).encode() + b'\n'
    for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, name + ' not reproduced')
    print('packet reproduced')


if __name__ == '__main__':
    main()

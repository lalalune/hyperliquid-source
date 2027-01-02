#!/usr/bin/env python3
"""RE-004 #3908. Rebuild the collector of dated token amounts and compare it with node #115. MIT.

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

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUSTC = ['rustc', '+1.95.0', '--edition=2024']
TARGET = ['--target', 'x86_64-unknown-linux-gnu', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings']
# address, source and role, codegen units, extra flags, part of the symbol
WINDOWS = [
    (0x23646e0, 'dated_rows', 7, [], 'from_iter'),
]
VENDOR = ROOT / 'src/node115-risk-spot-keyed-refresh/vendor'
NUM_TRAITS = ROOT / 'src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs'
CHRONO = ROOT / 'src/node115-base/vendor/chrono-0.4.38/src/lib.rs'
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


def data_check(obj, node, dest, entry, addend, width):
    """Compare the constant behind a data operand with the node; a record with pointers is only named."""
    e, y = entry
    if y['st_shndx'] == 'SHN_UNDEF':
        e, y = next(((e2, s2) for e2, s2 in obj.data if s2.name == y.name), (None, None))
        if e is None:
            return 'data operand of another crate, not compared'
    sec = e.get_section(y['st_shndx'])
    at = y['st_value'] + addend + 4
    if e.get_section_by_name('.rela' + sec.name):
        return 'panic location, not compared'
    ours = sec.data()[at:at + (y['st_size'] or width)]
    need(ours and ours == node.read(dest, len(ours)), f'constant at {dest:#x}')
    return f'constant, {len(ours)} bytes equal'


def stage(d):
    for f in (HERE / 'harness').iterdir():
        (Path(d) / f.name).write_bytes(f.read_bytes())


def rustc(d, *args):
    subprocess.run(['rustc', '+1.95.0', *map(str, args)], cwd=d, check=True, env=dict(os.environ, TMPDIR=d), stderr=subprocess.DEVNULL)


def allocator(d, flags):
    """The vendored allocator crates. The libc crate is replaced by the type names that they use."""
    (Path(d) / 'libc.rs').write_text('#![no_std]\n#![allow(non_camel_case_types)]\n'
                                     'pub use core::ffi::{c_char, c_int, c_uint, c_void};\npub type size_t = usize;\n')
    sys_crate, = VENDOR.glob('tikv-jemalloc-sys-*')
    flags = [*flags, '--crate-type=rlib', '--cap-lints=allow', '-L', '.']
    rustc(d, '--edition=2021', *flags, 'libc.rs')
    rustc(d, '--edition=2018', *flags, '--cfg', 'prefixed', '--crate-name=tikv_jemalloc_sys', '--extern', 'libc=liblibc.rlib', sys_crate / 'src/lib.rs')
    rustc(d, '--edition=2018', *flags, '--crate-name=tikv_jemallocator', '--extern', 'libc=liblibc.rlib',
          '--extern', 'tikv_jemalloc_sys=libtikv_jemalloc_sys.rlib', VENDOR / 'tikv-jemallocator-0.6.0/src/lib.rs')


def dates(d, flags):
    """The vendored chrono without default features."""
    flags = ['--edition=2021', *flags, '--crate-type=rlib', '--cap-lints=allow', '-L', '.']
    rustc(d, *flags, '--cfg', 'has_total_cmp', '--crate-name=num_traits', NUM_TRAITS)
    rustc(d, *flags, '--crate-name=chrono', '--extern', 'num_traits=libnum_traits.rlib', CHRONO)


def build(src, units, extra):
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        allocator(d, TARGET)
        dates(d, [*TARGET, '-Csymbol-mangling-version=v0'])
        flags = ['--edition=2024', *TARGET, *extra, '-Csymbol-mangling-version=v0', f'-Ccodegen-units={units}', '-L', '.']
        rustc(d, *flags, '--crate-type=rlib', '--extern', 'chrono=libchrono.rlib', 'maps.rs')
        rustc(d, *flags, '--crate-type=bin', '--crate-name=m', '--extern', 'maps=libmaps.rlib', '--extern', 'tikv_jemallocator=libtikv_jemallocator.rlib',
              '-Clto=thin', '-Csave-temps', '-Clinker=true', src + '.rs')
        return {p.name: p.read_bytes() for p in sorted(Path(d).glob('m.*.rcgu.o')) if p.name.startswith(('m.m.', 'm.maps.'))}


def tests(src):
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        flags = ['--edition=2024', '-O', '-Awarnings', '-Coverflow-checks=yes', '-L', '.']
        dates(d, ['-O'])
        rustc(d, *flags, '--crate-type=rlib', '--extern', 'chrono=libchrono.rlib', 'maps.rs')
        rustc(d, *flags, '--test', '--extern', 'chrono=libchrono.rlib', '--extern', 'maps=libmaps.rlib', src + '.rs', '-o', 'tests')
        out = subprocess.run(['./tests'], cwd=d, check=True, capture_output=True, text=True).stdout
        return next(l for l in out.splitlines() if l.startswith('test result: ok.')).split(';')[0]


def fields(rel):
    rows = []
    for row in rel:
        if len(row) < 3:
            raise ValueError('relocation row has fewer than three fields')
        o, k, a = row[:3]
        rows.append(dict(offset=o, kind=k, addend=a))
    return rows


def main():
    node = Node()
    builds = {w[1]: w[1:4] for w in WINDOWS}
    for src in builds:
        print('tests', src, tests(src))
    with ThreadPoolExecutor(2) as ex:
        one, two = ({n: f.result() for n, f in r.items()} for r in [{n: ex.submit(build, *b) for n, b in builds.items()} for _ in range(2)])
    digest = lambda r: {(n, k): sha(v) for n, o in r.items() for k, v in o.items()}
    need(digest(one) == digest(two), 'two builds differ')
    print(f'{len(builds)} builds, each made twice: {len(digest(one))} identical objects')
    objs = {n: Objects(o) for n, o in one.items()}
    records, bodies = [], bytearray()
    for va, role, units, extra, needle in WINDOWS:
        obj = objs[role]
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
                row['check'] = data_check(obj, node, dest, (obj.fn[name][0], y), a, 16)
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
        records.append(dict(role=role, start=va, end=frame['end'], frame=frame, codegen_units=units, extra_flags=extra, symbol=name,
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

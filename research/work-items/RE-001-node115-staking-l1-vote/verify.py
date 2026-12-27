#!/usr/bin/env python3
"""RE-008 #3928. Rebuild the vote step of the validator L1 vote tracker and compare it with node #115. MIT.

verify.py           rebuild twice, run the tests, compare, and require the saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect, hashlib, io, json, os, shutil, struct, subprocess, sys, tempfile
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
CARGO = ['--release', '--offline', '--locked', '--manifest-path', 'harness/Cargo.toml', '--target-dir', 'target']
TRIPLE = 'x86_64-unknown-linux-gnu'
FLAGS = ['-Csave-temps', '-Clinker=true', '-Csymbol-mangling-version=v0', '-Cstrip=debuginfo', '-Awarnings']
# address, role, part of the symbol
WINDOWS = [
    (0x3691520, 'l1-vote', 'VoteTracker4vote'),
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


def data_check(obj, node, dest, entry, addend):
    """Compare the constant behind a data operand with the node; a record with pointers is only named."""
    e, y = entry
    if y['st_shndx'] == 'SHN_UNDEF':
        e, y = next(((e2, s2) for e2, s2 in obj.data if s2.name == y.name), (None, None))
        if e is None:
            return 'data operand of another crate, not compared'
    sec = e.get_section(y['st_shndx'])
    at = y['st_value']
    if '.cst' in sec.name:  # A linker merges these one by one, so only the entry that the operand reads counts.
        width = sec['sh_entsize']
        ours, dest = sec.data()[at + addend + 4:][:width], dest + addend + 4
        need(len(ours) == width and ours == node.read(dest, width), f'constant at {dest:#x}')
        return f'constant pool entry at {dest:#x}, {width} bytes equal'
    if e.get_section_by_name('.rela' + sec.name):
        return 'record with pointers, not compared'
    ours = sec.data()[at:at + (y['st_size'] or sec.data_size)]
    need(ours and ours == node.read(dest, len(ours)), f'constant at {dest:#x}')
    return f'constant, {len(ours)} bytes equal'


def stage(d):
    shutil.copytree(HERE / 'harness', Path(d) / 'harness')


def build():
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        subprocess.run(['cargo', '+1.95.0', 'rustc', *CARGO, '--target', TRIPLE, '--', *FLAGS], cwd=d, check=True,
                       env=dict(os.environ, TMPDIR=d, CARGO_INCREMENTAL='0'), stderr=subprocess.DEVNULL)
        found = Path(d).glob(f'target/{TRIPLE}/release/deps/node115_l1_vote_tracker-*.node115_l1_vote_tracker.*.rcgu.o')
        return {p.name.split('.', 1)[1]: p.read_bytes() for p in sorted(found)}


def tests():
    with tempfile.TemporaryDirectory() as d:
        stage(d)
        out = subprocess.run(['cargo', '+1.95.0', 'test', *CARGO], cwd=d, check=True, capture_output=True, text=True,
                             env=dict(os.environ, TMPDIR=d, CARGO_INCREMENTAL='0')).stdout
        return next(l for l in out.splitlines() if l.startswith('test result: ok.')).split(';')[0]


def unwind(blobs, name, image, va):
    """Registry verdict of the compiled unwind record of one function."""
    want = image.frame(va)
    for blob in blobs.values():
        obj = uc.Object(blob)
        for f in obj.functions():
            if name in f[0]:
                got = obj.frame(f[1], f[2])
                verdict = uc.cause(got, want)  # `padding`: only the number of nop bytes at the end differs.
                need(verdict in ('equal', 'padding'), f'unwind record: {verdict} {uc.differences(got, want)} {got["cfa"].hex()} {want["cfa"].hex()}')
                fde, table = frame_sizes(want)
                return dict(result=verdict, record=frame_digest(got), fde_bytes=fde, lsda_bytes=table)
    need(False, 'no unwind record for ' + name)


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: aarch64-apple-darwin', 'release: 1.95.0', 'LLVM version: 22.1.2', 'tests test result: ok. 4 passed', 'made twice: 16 identical objects', '0x3691520 l1-vote: 2964 bytes, raw-equal 2805, outside fields 2788/2788, 44 operands, exception table 112 bytes equal, 2788 bit flips rejected', '  +0x079 -> 0x64dfb50 GOT slot, imported', '  +0x2d4 -> 0x37cb3c0 callee 522/554 bytes, different', '  +0x315 -> 0x3f0ed80 callee 39/1376 bytes, different', '  +0x366 -> 0x36dfda0 callee 864/82 bytes, different', '  +0x3a0 -> 0x79dcf8 constant, 104 bytes equal', '  +0x3af -> 0x4591c0 constant pool entry at 0x4591c0, 8 bytes equal', '  +0x3ce -> 0x64df508 GOT slot, imported', '  +0x3e1 -> 0x3cc87b0 callee 6/826 bytes, different', '  +0x42f -> 0x64df508 GOT slot, imported', '  +0x44f -> 0x64e8d08 GOT slot, RELATIVE 0x4224b30', '  +0x47f -> 0x64e4f48 GOT slot, RELATIVE 0x3c3f5a0', '  +0x504 -> 0x64dfb50 GOT slot, imported', '  +0x614 -> 0x392cc20 callee 845/845 bytes, different', '  +0x69e -> 0x35be880 callee 243/243 bytes, equal outside fields', '  +0x6bf -> 0x4553fd0 callee 459/459 bytes, equal outside fields', '  +0x6e5 -> 0x4553fd0 after our jump: callee 459/459 bytes, equal outside fields', '  +0x72a -> 0x64df508 GOT slot, imported', '  +0x74c -> 0x4592f0 constant pool entry at 0x4592f0, 8 bytes equal', '  +0x752 -> 0x64e0f70 GOT slot, RELATIVE 0x15ed960', '  +0x7b5 -> 0x64e0f78 GOT slot, RELATIVE 0x162a9a0', '  +0x82a -> 0x64e0aa0 GOT slot, RELATIVE 0x16290d0', '  +0x856 -> 0x4679d0 constant, 12 bytes equal', '  +0x880 -> 0x64e8d10 GOT slot, RELATIVE 0x4224130', '  +0x8df -> 0x79d37c constant, 15 bytes equal', '  +0x8f1 -> 0x3f0e380 callee 229/224 bytes, different', '  +0x9a9 -> 0x3f1a030 callee 266/285 bytes, different', '  +0x9b6 -> 0x3f1a7c0 callee 100/100 bytes, equal outside fields', '  +0x9c3 -> 0x36cf7f0 callee 39/39 bytes, equal outside fields', '  +0xa32 -> 0x3f0e460 callee 107/520 bytes, different', '  +0xa89 -> 0x64df4a0 GOT slot, RELATIVE 0x635de30', '  +0xab1 -> 0x7c624d constant, 20 bytes equal', '  +0xab8 -> 0x647dc88 record with pointers, not compared', '  +0xac3 -> 0x64df770 GOT slot, RELATIVE 0x1680bd0', '  +0xaca -> 0x646eb90 record with pointers, not compared', '  +0xad0 -> 0x64df520 GOT slot, RELATIVE 0x1681da0', '  +0xad9 -> 0x6468e20 record with pointers, not compared', '  +0xadf -> 0x64df848 GOT slot, RELATIVE 0x1681e40', '  +0xaf1 -> 0x36de560 callee 39/155 bytes, different', '  +0xb28 -> 0x36dfda0 callee 864/82 bytes, different', '  +0xb3c -> 0x36cf7f0 callee 39/39 bytes, equal outside fields', '  +0xb71 -> 0x36dfda0 callee 864/82 bytes, different', '  +0xb82 -> 0x36dfda0 callee 864/82 bytes, different', '  +0xb8a -> 0x63f0a50 external callee, not compared', '  +0xb90 -> 0x64df4c0 GOT slot, RELATIVE 0x1680cab', 'packet reproduced']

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
                (_, body, r2, _), via = obj.get(sym), ''
                if len(body) == 5 and body[0] == 0xe9:  # Our function only jumps to the function that the node calls.
                    via, (_, body, r2, _) = 'after our jump: ', obj.get(r2[0][3])
                if dest in node.starts:
                    h = node.fde(dest)
                    tb = node.read(dest, h['end'] - dest)
                    same = len(body) == len(tb) and (compare(body, tb, fields(r2))['relocation_qualified'] if r2 else body == tb)
                    row['check'] = via + f'callee {len(body)}/{len(tb)} bytes, ' + ('equal outside fields' if same else 'different')
                else:
                    row['check'] = 'callee without its own FDE'
            elif k == 4:
                row['check'] = 'external callee, not compared'
            else:
                row['check'] = data_check(obj, node, dest, (obj.fn[name][0], y), a)
            rows.append(row)
        for dest in seen.values():  # Two functions may share a target only if their code is the same, directly or after a jump.
            twins = {t for t, d in seen.items() if d == dest}
            if len(twins) > 1:
                codes = [obj.get(t) for t in sorted(twins)]
                codes = {(obj.get(c[2][0][3]) if len(c[1]) == 5 and c[1][0] == 0xe9 else c)[1] for c in codes}
                need(len(codes) == 1, f'{role}: different functions share {dest:#x}')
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
    doc = json.dumps(dict(node_sha256=SHA, build=' '.join(['cargo', '+1.95.0', 'rustc'] + CARGO + ['--target', TRIPLE, '--'] + FLAGS), records=records,
                          inputs={str(f.relative_to(HERE)): sha(f.read_bytes()) for f in sorted((HERE / 'harness').rglob('*')) if f.is_file()}),
                     indent=1).encode() + b'\n'
    for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, name + ' not reproduced')
    print('packet reproduced')


if __name__ == '__main__':
    main()

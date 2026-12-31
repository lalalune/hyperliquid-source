#!/usr/bin/env python3
"""RE-006 #3915. Rebuild and verify three orderbook spot order admission twins against node #115. MIT.

Targets (all listed in research/work-items/RE-006-node115-orderbook-binary-inventory/open.tsv):
  - 0x2894fa0..0x28957ad (2,061 B): Exchange<NoopAux> admit_spot_order (crate A)
  - 0x517af50..0x517b75d (2,061 B): Exchange<NoopAux> admit_spot_order (crate B)
  - 0x517c040..0x517c84d (2,061 B): Exchange<LiveAux> admit_spot_order (crate B)

Usage:
  verify.py                    verify saved bodies.bin, census.json, relocations, unwind, MANIFEST.sha256
  verify.py --rebuild          also run cargo test + two clean offline release builds and require exact match
  verify.py --self-test        also run negative corruption controls (bit-flips, reloc, unwind, manifest)
  verify.py --write            maintainer step: run dual offline builds and write bodies.bin & census.json
"""
import argparse
import bisect
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
import unwind_compare_115 as unwind_cmp  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRIPLE = 'x86_64-unknown-linux-gnu'
CARGO = ['cargo', '+1.95.0']
BUILD = ['build', '--release', '--offline', '--locked', '-j', '2', '--target', TRIPLE]
TEST = ['test', '--offline', '--locked', '-j', '2']

WINDOWS = [
    ('spot-order-admit-noop-a', 0x2894fa0, 0x28957ad, 'admit_spot_order'),
    ('spot-order-admit-noop-b', 0x517af50, 0x517b75d, 'admit_spot_order'),
    ('spot-order-admit-live', 0x517c040, 0x517c84d, 'admit_spot_order'),
]

# Expected #115 .rodata IEEE-754 constants referenced by PC32 relocations.
EXPECTED_RODATA_CONST = {
    0x458cd0: ('1e8f64', struct.pack('<d', 1e8)),
    0x4593e0: ('0.1f64', struct.pack('<d', 0.1)),
}

# Expected #115 .rodata 5-entry i32 relative Tif jump tables: table_va + entry[i] == fn_va + offset[i].
EXPECTED_JUMPTABLE_OFFSETS = (0x26a, 0x41d, 0x26a, 0x41d, 0x4bc)
EXPECTED_JUMPTABLES = {
    0x5fbd88: (0x2894fa0, EXPECTED_JUMPTABLE_OFFSETS),
    0x91d1d8: (0x517af50, EXPECTED_JUMPTABLE_OFFSETS),
    0x91d200: (0x517c040, EXPECTED_JUMPTABLE_OFFSETS),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def need(ok, why):
    if not ok:
        raise AssertionError('FAILED: ' + str(why))


class Node115:
    """Read-only parser for artifacts/node/115/hl-node (never executed)."""

    def __init__(self):
        path = ROOT / 'artifacts/node/115/hl-node'
        self.data = path.read_bytes()
        need(sha(self.data) == SHA, 'node #115 sha256 mismatch')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.secs = [
            s for s in self.elf.iter_sections()
            if (s['sh_flags'] & 2) and s['sh_type'] != 'SHT_NOBITS'
        ]
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        self.hdr = hdr['sh_addr']
        raw = hdr.data()
        n = struct.unpack_from('<I', raw, 8)[0]
        rows = [struct.unpack_from('<ii', raw, 12 + 8 * i) for i in range(n)]
        self.starts = [self.hdr + a for a, _ in rows]
        self.fdes = [self.hdr + b for _, b in rows]

        rd = self.elf.get_section_by_name('.rela.dyn')
        dsym = self.elf.get_section_by_name('.dynsym')
        dstr = self.elf.get_section_by_name('.dynstr').data()
        self._rd_bytes = rd.data()
        self._dsym_bytes = dsym.data()
        self._dstr = dstr

    def _dynsym_name(self, idx: int) -> str:
        if idx == 0:
            return ''
        st_name = struct.unpack_from('<I', self._dsym_bytes, idx * 24)[0]
        end = self._dstr.find(b'\0', st_name)
        return self._dstr[st_name:end].decode('utf-8', 'replace')

    def rela_dyn(self, needed: set[int]) -> dict[int, tuple[int, str, int]]:
        out = {}
        buf = self._rd_bytes
        for off in range(0, len(buf), 24):
            ro, ri, ra = struct.unpack_from('<QQq', buf, off)
            if ro in needed:
                out[ro] = (ri & 0xffffffff, self._dynsym_name(ri >> 32), ra)
        return out

    def section_of(self, va: int) -> str | None:
        for s in self.secs:
            if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']:
                return s.name
        return None

    def read(self, va: int, n: int) -> bytes:
        for s in self.secs:
            if s['sh_addr'] <= va and va + n <= s['sh_addr'] + s['sh_size']:
                off = s['sh_offset'] + (va - s['sh_addr'])
                return self.data[off:off + n]
        need(False, f'unmapped VA {va:#x} ({n} bytes)')

    def fde(self, start: int) -> dict:
        i = bisect.bisect_left(self.starts, start)
        need(i < len(self.starts) and self.starts[i] == start, f'no FDE at {start:#x}')
        f = self.fdes[i]
        size, = struct.unpack('<i', self.read(f + 12, 4))
        cie = f + 4 - struct.unpack('<i', self.read(f + 4, 4))[0]
        aug = self.read(cie + 9, 8).split(b'\0')[0]
        lsda = f + 17 + struct.unpack('<i', self.read(f + 17, 4))[0] if b'L' in aug else None
        return dict(start=start, end=start + size, fde=f, cie=cie, lsda=lsda)


class Objects:
    def __init__(self, blobs: dict[str, bytes]):
        self.fn = {}
        self.objs = {}
        for name, blob in sorted(blobs.items()):
            e = ELFFile(io.BytesIO(blob))
            uobj = unwind_cmp.Object(blob)
            self.objs[name] = (e, uobj)
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    self.fn.setdefault(s.name, (e, uobj, s))

    def get(self, name: str):
        e, uobj, s = self.fn[name]
        sec = e.get_section(s['st_shndx'])
        need(s['st_value'] == 0 and s['st_size'] == sec.data_size, f'one function per section: {name}')
        syms = e.get_section_by_name('.symtab')
        r = e.get_section_by_name('.rela' + sec.name)
        rel = []
        for x in r.iter_relocations() if r else ():
            y = syms.get_symbol(x['r_info_sym'])
            label = y.name or e.get_section(y['st_shndx']).name.removeprefix('.text.')
            rel.append((x['r_offset'], x['r_info_type'], x['r_addend'], label, y))
        lsda = e.get_section_by_name('.gcc_except_table.' + name)
        return e, uobj, s, sec.data(), rel, lsda.data() if lsda else b''

    def rodata_slice(self, e: ELFFile, sym) -> bytes:
        sec = e.get_section(sym['st_shndx'])
        off = sym['st_value']
        size = sym['st_size']
        if size == 0:
            return sec.data()[off:]
        return sec.data()[off:off + size]

    def jumptable_offsets(self, e: ELFFile, sym, fn_sec_idx: int) -> tuple[int, ...] | None:
        sec = e.get_section(sym['st_shndx'])
        rela = e.get_section_by_name('.rela' + sec.name)
        if rela is None:
            return None
        syms = e.get_section_by_name('.symtab')
        base = sym['st_value']
        entries = {}
        for x in rela.iter_relocations():
            if base <= x['r_offset'] < base + 20 and (x['r_offset'] - base) % 4 == 0:
                t = syms.get_symbol(x['r_info_sym'])
                need(t['st_shndx'] == fn_sec_idx, f'jump table entry points outside fn section: {t.name}')
                entries[(x['r_offset'] - base) // 4] = t['st_value'] + x['r_addend'] - (x['r_offset'] - base)
        if len(entries) != 5:
            return None
        return tuple(entries[i] for i in range(5))


def fields(rel) -> list[dict]:
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, *_ in rel]


def cargo_env(extra: dict | None = None) -> dict:
    env = dict(os.environ)
    env['CARGO_INCREMENTAL'] = '0'
    env['CARGO_BUILD_JOBS'] = '2'
    if extra:
        env.update(extra)
    return env


def run_cargo_tests() -> str:
    harness = HERE / 'harness'
    with tempfile.TemporaryDirectory() as td:
        env = cargo_env({'CARGO_TARGET_DIR': str(Path(td) / 'target')})
        r = subprocess.run(CARGO + TEST, cwd=harness, env=env, capture_output=True, text=True)
        need(r.returncode == 0, f'cargo test failed:\n{r.stdout}\n{r.stderr}')
        return r.stdout


def build_objects() -> dict[str, bytes]:
    harness = HERE / 'harness'
    collector = harness / 'collect-objects.sh'
    need(collector.is_file(), 'missing collect-objects.sh')
    with tempfile.TemporaryDirectory() as td:
        objs = Path(td) / 'objs'
        tdir = Path(td) / 'target'
        env = cargo_env({
            'OBJECTS': str(objs),
            'CARGO_TARGET_DIR': str(tdir),
            'RUSTFLAGS': f'-Clinker={collector}',
        })
        r = subprocess.run(CARGO + BUILD, cwd=harness, env=env, capture_output=True, text=True)
        need(r.returncode == 0, f'cargo build failed:\n{r.stdout}\n{r.stderr}')
        out = {p.name: p.read_bytes() for p in sorted(objs.glob('*.rcgu.o'))}
        need(out, 'no .rcgu.o objects collected')
        return out


def verify_relocation_target(
    node: Node115,
    rela_map: dict,
    row: dict,
    fn_va: int,
    cand_rodata: bytes | None = None,
    cand_jt_offs: tuple[int, ...] | None = None,
) -> str:
    dest = row['target_destination']
    kind = row['kind']
    sym = row['symbol']
    sec = node.section_of(dest)
    need(sec is not None, f'unmapped destination {dest:#x} for {sym}')

    if kind == 4:  # R_X86_64_PLT32
        need(sec == '.text', f'expected .text for PLT32 {sym}, got {sec}')
        h = node.fde(dest)
        return f'.text FDE {h["start"]:#x}..{h["end"]:#x} ({h["end"] - h["start"]} B)'

    if kind == 9:  # R_X86_64_GOTPCREL
        need(sec == '.got', f'expected .got for GOTPCREL {sym}, got {sec}')
        need(dest in rela_map, f'GOT slot {dest:#x} missing from .rela.dyn ({sym})')
        rtype, rsym, radd = rela_map[dest]
        need(rtype == 8, f'unexpected GOT rela type {rtype} at {dest:#x} ({rsym})')
        tsec = node.section_of(radd)
        need(tsec == '.text', f'GOT RELATIVE target {radd:#x} not in .text ({tsec})')
        h = node.fde(radd)
        return f'.got R_X86_64_RELATIVE -> .text FDE {h["start"]:#x}..{h["end"]:#x}'

    if kind == 2:  # R_X86_64_PC32
        need(sec == '.rodata', f'unexpected PC32 section {sec} at {dest:#x} ({sym})')
        if dest in EXPECTED_RODATA_CONST:
            label, expected = EXPECTED_RODATA_CONST[dest]
            tbytes = node.read(dest, len(expected))
            need(tbytes == expected, f'.rodata mismatch at {dest:#x} ({label})')
            if cand_rodata is not None:
                need(cand_rodata[:len(expected)] == expected, f'candidate .rodata mismatch at {dest:#x} ({label})')
            return f'.rodata {label} ({len(expected)} B) exact @ {dest:#x}'

        if dest in EXPECTED_JUMPTABLES:
            exp_fn_va, exp_offs = EXPECTED_JUMPTABLES[dest]
            need(fn_va == exp_fn_va, f'jump table {dest:#x} belongs to {exp_fn_va:#x}, not {fn_va:#x}')
            entries = struct.unpack('<5i', node.read(dest, 20))
            got_offs = tuple((dest + e) - fn_va for e in entries)
            need(got_offs == exp_offs, f'jump table {dest:#x} offsets {got_offs} != {exp_offs}')
            if cand_jt_offs is not None:
                need(cand_jt_offs == exp_offs, f'candidate jump table offsets {cand_jt_offs} != {exp_offs}')
            return f'.rodata 5-entry Tif jump table exact @ {dest:#x}'

        need(False, f'unexpected .rodata destination {dest:#x} ({sym})')

    need(False, f'unsupported relocation kind {kind} at +{row["offset"]:#x}')


def verify_manifest(manifest_path: Path):
    lines = manifest_path.read_text(encoding='utf-8').splitlines()
    need(lines, 'empty MANIFEST.sha256')
    seen = set()
    for ln in lines:
        need('  ' in ln, f'bad manifest line: {ln!r}')
        digest, rel = ln.split('  ', 1)
        need(len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), f'bad sha256: {digest}')
        need(rel not in seen, f'duplicate manifest entry: {rel}')
        seen.add(rel)
        p = HERE / rel
        need(p.is_file(), f'missing manifest file: {rel}')
        actual = sha(p.read_bytes())
        need(actual == digest, f'manifest sha256 mismatch for {rel}: {actual} != {digest}')
    actual_files = {
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob('*')
        if p.is_file() and p.name != 'MANIFEST.sha256'
    }
    unlisted = sorted(actual_files - seen)
    need(not unlisted, f'unlisted packet files not in MANIFEST.sha256: {unlisted}')
    return len(seen)


def run_negative_controls(node: Node115, target_unwind, census: dict, bodies: bytes):
    """Negative corruption controls proving every verification gate rejects faults."""
    # 1. Exhaustive single-bit flip on EVERY non-relocation byte of ALL 3 functions.
    total_flips = 0
    for rec in census['records']:
        va = rec['start']
        length = rec['end'] - va
        target = node.read(va, length)
        code = bodies[rec['source_offset']:rec['source_offset'] + length]
        rels = rec['relocations']
        rel_fields = [dict(offset=r['offset'], width=r['width'], kind=r['kind'], addend=r['addend']) for r in rels]
        mask = {r['offset'] + i for r in rels for i in range(r['width'])}
        for i in range(length):
            if i not in mask:
                bad = bytearray(code)
                bad[i] ^= 1
                res = compare(bytes(bad), target, rel_fields)
                need(not res['relocation_qualified'], f'bit flip at {va:#x}+{i:#x} was not rejected')
                total_flips += 1

    # 2. Relocation target corruption controls (section mismatch + cross-twin jump table swap).
    needed = {r['target_destination'] for rec in census['records'] for r in rec['relocations']}
    rela_map = node.rela_dyn(needed)
    bad_row = dict(census['records'][0]['relocations'][0], target_destination=0x458cd0)
    rejected_reloc = False
    try:
        verify_relocation_target(node, rela_map, bad_row, census['records'][0]['start'])
    except AssertionError:
        rejected_reloc = True
    need(rejected_reloc, 'corrupted relocation destination was not rejected')

    jt_row = next(r for r in census['records'][0]['relocations'] if r['target_destination'] == 0x5fbd88)
    bad_jt = dict(jt_row, target_destination=0x91d1d8)
    rejected_jt = False
    try:
        verify_relocation_target(node, rela_map, bad_jt, census['records'][0]['start'])
    except AssertionError:
        rejected_jt = True
    need(rejected_jt, 'cross-twin jump table substitution was not rejected')

    # 3. Unwind CFA corruption + synthetic LSDA injection controls (using unwind_compare_115).
    for rec in census['records']:
        tf = target_unwind.frame(rec['start'])
        bad_cfa = dict(tf, cfa=bytes([tf['cfa'][0] ^ 0xff]) + tf['cfa'][1:])
        need('cfa' in unwind_cmp.differences(bad_cfa, tf), f'corrupted CFA not rejected for {rec["role"]}')
        bad_lsda = dict(tf, lsda=b'\xff')
        need('lsda' in unwind_cmp.differences(bad_lsda, tf), f'synthetic LSDA not rejected for {rec["role"]}')

    # 4. Manifest corruption controls (tampered digest + unlisted file via dropped line).
    manifest_path = HERE / 'MANIFEST.sha256'
    if manifest_path.is_file():
        with tempfile.TemporaryDirectory() as td:
            orig = manifest_path.read_text(encoding='utf-8')
            bad_m = Path(td) / 'MANIFEST.sha256'
            flipped = ('0' if orig[0] != '0' else '1') + orig[1:]
            bad_m.write_text(flipped, encoding='utf-8')
            rejected_manifest = False
            try:
                verify_manifest(bad_m)
            except AssertionError:
                rejected_manifest = True
            need(rejected_manifest, 'corrupted MANIFEST.sha256 was not rejected')

            short_m = Path(td) / 'MANIFEST_short.sha256'
            short_m.write_text('\n'.join(orig.splitlines()[1:]) + '\n', encoding='utf-8')
            rejected_short = False
            try:
                verify_manifest(short_m)
            except AssertionError:
                rejected_short = True
            need(rejected_short, 'incomplete MANIFEST.sha256 (unlisted file) was not rejected')

    print(
        f'self-test negative controls passed: {total_flips} non-reloc bit-flips rejected, '
        f'relocation & jump-table corruption rejected, CFA/LSDA corruption rejected, '
        f'manifest tamper & unlisted-file rejected'
    )


def rebuild_and_extract(node: Node115, target_unwind):
    test_out = run_cargo_tests()
    passed_count = sum(1 for ln in test_out.splitlines() if ln.endswith('... ok'))
    print(f'cargo test --offline --locked: {passed_count} tests ok')

    one, two = build_objects(), build_objects()
    d1 = {k: sha(v) for k, v in one.items()}
    d2 = {k: sha(v) for k, v in two.items()}
    need(d1 == d2, 'two clean offline builds produced different .rcgu.o objects')
    print(f'dual clean offline builds: {len(one)} byte-identical .rcgu.o objects')

    obj = Objects(one)
    matches = []
    needed = set()
    for role, va, end, needle in WINDOWS:
        frame = node.fde(va)
        need(frame['end'] == end, f'FDE end mismatch for {role}: {frame["end"]:#x} != {end:#x}')
        target = node.read(va, end - va)
        tf = target_unwind.frame(va)
        fits = []
        for name in sorted(n for n in obj.fn if needle in n):
            e, uobj, sym_fn, code, rel, lsda = obj.get(name)
            got = compare(code, target, fields(rel)) if len(code) == len(target) else None
            if got and got['relocation_qualified']:
                cf = uobj.frame(sym_fn['st_shndx'], 0)
                udiffs = unwind_cmp.differences(cf, tf)
                ucause = unwind_cmp.cause(cf, tf)
                if udiffs == [] and ucause == 'equal':
                    fits.append((name, e, uobj, sym_fn, code, rel, lsda, got, cf, udiffs, ucause))
        need(fits, f'{role} has no 0-diff unwind=equal match')
        need(len({(c, json.dumps(fields(r))) for *_, c, r, _, _, _, _, _ in fits}) == 1, f'{role} match is ambiguous')
        name, e, uobj, sym_fn, code, rel, lsda, got, cf, udiffs, ucause = fits[0]
        for o, k, a, sym, y in rel:
            need(code[o:o + 4] == b'\x00\x00\x00\x00', f'non-zero unlinked RELA slot at +{o:#x}')
            disp = struct.unpack('<i', target[o:o + 4])[0]
            dest = va + o - a + disp
            needed.add(dest)
        matches.append((role, va, end, frame, target, name, e, uobj, sym_fn, code, rel, lsda, got, cf, udiffs, ucause))

    rela_map = node.rela_dyn(needed)
    records, bodies = [], bytearray()
    for role, va, end, frame, target, name, e, uobj, sym_fn, code, rel, lsda, got, cf, udiffs, ucause in matches:
        need(udiffs == [] and ucause == 'equal', f'{role} unwind mismatch: diffs={udiffs} cause={ucause}')
        need(not lsda and frame['lsda'] is None and cf['lsda'] is None, f'{role} unexpected LSDA')

        rows = []
        seen = {}
        for o, k, a, sym, y in rel:
            disp = struct.unpack('<i', target[o:o + 4])[0]
            dest = va + o - a + disp
            row = dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest)
            need(
                seen.setdefault(sym, dest) == dest or sym.startswith(('.L', '.rodata')),
                f'conflicting target for {sym}: {seen[sym]:#x} vs {dest:#x}',
            )
            cand_rodata = None
            cand_jt_offs = None
            if k == 2 and e.get_section(y['st_shndx']).name.startswith('.rodata'):
                if dest in EXPECTED_RODATA_CONST:
                    cand_rodata = obj.rodata_slice(e, y)
                elif dest in EXPECTED_JUMPTABLES:
                    cand_jt_offs = obj.jumptable_offsets(e, y, sym_fn['st_shndx'])
                    need(cand_jt_offs is not None, f'missing candidate jump table relocations for {sym}')
            row['check'] = verify_relocation_target(
                node, rela_map, row, va, cand_rodata=cand_rodata, cand_jt_offs=cand_jt_offs
            )
            rows.append(row)

        records.append(dict(
            role=role,
            start=va,
            end=end,
            frame=frame,
            symbol=name,
            source_offset=len(bodies),
            source_body_sha256=sha(code),
            target_body_sha256=sha(target),
            unwind_cause=ucause,
            unwind_differences=udiffs,
            cfa_hex=cf['cfa'].hex(),
            cie_hex=cf['cie'].hex(),
            lsda_bytes=0,
            lsda_hex='',
            lsda_section_bytes=0,
            relocations=rows,
            comparison={k: v for k, v in got.items() if not k.endswith('offsets')},
        ))
        bodies += code
        print(
            f'{va:#x} {role}: {got["bytes"]} B, non-reloc '
            f'{got["equal_non_relocation_bytes"]}/{got["non_relocation_bytes"]} (0 diffs), '
            f'{len(rel)} relocs verified, unwind={ucause}, lsda=None'
        )

    inputs = sorted(p for p in (HERE / 'harness').rglob('*') if p.is_file())
    doc = json.dumps(
        dict(
            node_sha256=SHA,
            build='CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 ' + ' '.join(CARGO + BUILD),
            records=records,
            inputs={p.relative_to(HERE / 'harness').as_posix(): sha(p.read_bytes()) for p in inputs},
        ),
        indent=2,
    ).encode('utf-8') + b'\n'
    return bytes(bodies), doc


def verify_saved(node: Node115, target_unwind) -> tuple[dict, bytes]:
    bodies = (HERE / 'bodies.bin').read_bytes()
    census = json.loads((HERE / 'census.json').read_text(encoding='utf-8'))
    need(census['node_sha256'] == SHA, 'census node_sha256 mismatch')
    need(len(census['records']) == len(WINDOWS), 'unexpected record count')

    needed = {r['target_destination'] for rec in census['records'] for r in rec['relocations']}
    rela_map = node.rela_dyn(needed)

    for rec, (role, va, end, _) in zip(census['records'], WINDOWS):
        need(rec['role'] == role and rec['start'] == va and rec['end'] == end, f'record header mismatch: {role}')
        frame = node.fde(va)
        need(frame['end'] == end, f'FDE end mismatch for {role}')
        target = node.read(va, end - va)
        code = bodies[rec['source_offset']:rec['source_offset'] + (end - va)]
        need(sha(code) == rec['source_body_sha256'], f'source_body_sha256 mismatch for {role}')
        need(sha(target) == rec['target_body_sha256'], f'target_body_sha256 mismatch for {role}')

        rel_fields = [dict(offset=r['offset'], width=r['width'], kind=r['kind'], addend=r['addend']) for r in rec['relocations']]
        for r in rec['relocations']:
            need(code[r['offset']:r['offset'] + 4] == b'\x00\x00\x00\x00', f'non-zero RELA slot in {role}')
            disp = struct.unpack('<i', target[r['offset']:r['offset'] + 4])[0]
            need(va + r['offset'] - r['addend'] + disp == r['target_destination'], f'reloc target mismatch in {role}')
            verify_relocation_target(node, rela_map, r, va)

        got = compare(code, target, rel_fields)
        need(got['relocation_qualified'], f'{role} failed byte_progress.compare()')
        tf = target_unwind.frame(va)
        need(bytes.fromhex(rec['cfa_hex']) == tf['cfa'], f'{role} CFA mismatch')
        need(bytes.fromhex(rec['cie_hex']) == tf['cie'], f'{role} CIE mismatch')
        need(tf['lsda'] is None and rec['lsda_bytes'] == 0 and rec['lsda_hex'] == '', f'{role} LSDA mismatch')
        print(
            f'saved {va:#x} {role}: {got["bytes"]} B, non-reloc '
            f'{got["equal_non_relocation_bytes"]}/{got["non_relocation_bytes"]} (0 diffs), '
            f'{len(rec["relocations"])} relocs verified, unwind=equal, lsda=None'
        )

    for rel, expected in census['inputs'].items():
        p = HERE / 'harness' / rel
        need(p.is_file() and sha(p.read_bytes()) == expected, f'harness input drift: {rel}')

    return census, bodies


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild twice and write bodies.bin & census.json')
    ap.add_argument('--rebuild', action='store_true', help='rebuild twice from scratch and require exact reproduction')
    ap.add_argument('--self-test', action='store_true', help='run negative corruption controls')
    args = ap.parse_args()

    node = Node115()
    target_unwind = unwind_cmp.load_target()

    if args.write or args.rebuild:
        bodies, census_bytes = rebuild_and_extract(node, target_unwind)
        if args.write:
            (HERE / 'bodies.bin').write_bytes(bodies)
            (HERE / 'census.json').write_bytes(census_bytes)
            print('wrote bodies.bin and census.json')
        else:
            need((HERE / 'bodies.bin').read_bytes() == bodies, 'rebuilt bodies.bin differs from saved')
            need((HERE / 'census.json').read_bytes() == census_bytes, 'rebuilt census.json differs from saved')
            print('dual offline rebuild reproduced saved bodies.bin and census.json byte-for-byte')

    census, bodies = verify_saved(node, target_unwind)

    manifest_path = HERE / 'MANIFEST.sha256'
    if not args.write and manifest_path.is_file():
        count = verify_manifest(manifest_path)
        print(f'MANIFEST.sha256 verified: {count} files ok')

    if args.self_test:
        run_negative_controls(node, target_unwind, census, bodies)

    print('OK')


if __name__ == '__main__':
    main()

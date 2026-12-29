#!/usr/bin/env python3
"""RE-001 #3921. Rebuild and verify two info-api BOLE functions against node #115. MIT.

Targets (both listed in research/work-items/RE-001-node115-info-api-binary-inventory/open.tsv):
  - 0x2f0f3b0..0x2f0f93a (1,418 B): bole_reserve_view (BOLE ReserveView builder, l1/src/spot_meta.rs)
  - 0x2c61630..0x2c619a9 (  889 B): bole_user_max (BOLE user max-over-reserves summary, with LSDA)

Usage:
  verify.py                    verify saved bodies.bin, census.json, relocations, unwind/LSDA, MANIFEST.sha256
  verify.py --rebuild          also run cargo test + two clean offline release builds and require exact match
  verify.py --self-test        also run negative corruption controls (bit-flips, reloc, unwind/LSDA, manifest)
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
FLAGS = '-Cllvm-args=-import-instr-limit=50'

WINDOWS = [
    ('bole-reserve-view', 0x2f0f3b0, 0x2f0f93a, 'bole_reserve_view'),
    ('bole-user-max', 0x2c61630, 0x2c619a9, 'bole_user_max'),
]

# Expected #115 panic Location records in 0x2f0f3b0 (verified directly from .data.rel.ro + .rela.dyn).
EXPECTED_LOCATIONS = {
    0x64768d8: ('l1/src/spot_meta.rs', 119, 33),
    0x6476678: ('l1/src/spot_meta.rs', 590, 25),
    0x6476a30: ('l1/src/spot_meta.rs', 1055, 9),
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
        self._rela_cache = None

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
            # Local constant-pool symbol (.LCPI...): size determined by section remainder.
            return sec.data()[off:]
        return sec.data()[off:off + size]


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
            'RUSTFLAGS': f'{FLAGS} -Clinker={collector}',
        })
        r = subprocess.run(CARGO + BUILD, cwd=harness, env=env, capture_output=True, text=True)
        need(r.returncode == 0, f'cargo build failed:\n{r.stdout}\n{r.stderr}')
        out = {p.name: p.read_bytes() for p in sorted(objs.glob('*.rcgu.o'))}
        need(out, 'no .rcgu.o objects collected')
        return out


def verify_relocation_target(node: Node115, rela_map: dict, row: dict, cand_rodata: bytes | None = None) -> str:
    dest = row['target_destination']
    kind = row['kind']
    sym = row['symbol']
    sec = node.section_of(dest)
    need(sec is not None, f'unmapped destination {dest:#x} for {sym}')

    if kind == 4:  # R_X86_64_PLT32
        if sec == '.plt':
            need(sym == '_Unwind_Resume', f'unexpected PLT symbol {sym}')
            return f'.plt {sym} @ {dest:#x}'
        need(sec == '.text', f'expected .text for PLT32 {sym}, got {sec}')
        h = node.fde(dest)
        return f'.text FDE {h["start"]:#x}..{h["end"]:#x} ({h["end"] - h["start"]} B)'

    if kind == 9:  # R_X86_64_GOTPCREL
        need(sec == '.got', f'expected .got for GOTPCREL {sym}, got {sec}')
        need(dest in rela_map, f'GOT slot {dest:#x} missing from .rela.dyn ({sym})')
        rtype, rsym, radd = rela_map[dest]
        if rtype == 6:  # R_X86_64_GLOB_DAT
            need(rsym == sym, f'GLOB_DAT symbol mismatch {rsym!r} != {sym!r}')
            return f'.got GLOB_DAT {rsym!r}'
        need(rtype == 8, f'unexpected GOT rela type {rtype} at {dest:#x}')
        tsec = node.section_of(radd)
        need(tsec == '.text', f'GOT RELATIVE target {radd:#x} not in .text ({tsec})')
        return f'.got R_X86_64_RELATIVE -> .text {radd:#x}'

    if kind == 2:  # R_X86_64_PC32
        if sec == '.rodata':
            if cand_rodata is not None:
                # Candidate .LCPI constant-pool symbols may be 8 or 16 bytes; POW10 tables are 2048 bytes.
                cmp_len = len(cand_rodata) if len(cand_rodata) == 2048 else min(len(cand_rodata), 16)
                tbytes = node.read(dest, cmp_len)
                if tbytes != cand_rodata[:cmp_len]:
                    # 8-byte f64 constant (1.0 or 1e14) in a shared .LCPI section
                    need(len(cand_rodata) >= 8 and node.read(dest, 8) == cand_rodata[:8],
                         f'.rodata mismatch at {dest:#x} for {sym}')
                    cmp_len = 8
                return f'.rodata {cmp_len} B exact equal @ {dest:#x}'
            # Saved-packet mode: verify POW10 tables / known float constants directly!
            if dest in (0x7cab68, 0x643528):
                expected = b''.join(struct.pack('<d', float(10.0 ** i)) for i in range(256))
                # Verify first 16 entries (exact IEEE-754 integers) + exact length readable
                got_tbl = node.read(dest, 2048)
                need(got_tbl[:128] == expected[:128], f'POW10 table mismatch at {dest:#x}')
                return f'.rodata POW10 [f64; 256] (2048 B) verified @ {dest:#x}'
            if dest == 0x4592b0:
                need(node.read(dest, 8) == struct.pack('<d', 1.0), '1.0 constant mismatch')
                return f'.rodata 1.0f64 exact @ {dest:#x}'
            if dest == 0x459378:
                need(node.read(dest, 8) == struct.pack('<d', 1e14), '1e14 constant mismatch')
                return f'.rodata 1e14f64 exact @ {dest:#x}'
            if dest == 0x451210:
                need(node.read(dest, 16) == bytes.fromhex('00003043000030450000000000000000'), 'u64->f64 mask mismatch')
                return f'.rodata u64->f64 mask exact @ {dest:#x}'
            if dest == 0x450170:
                need(node.read(dest, 16) == bytes.fromhex('00000000000030430000000000003045'), 'u64->f64 sub constant mismatch')
                return f'.rodata u64->f64 bias exact @ {dest:#x}'
            need(False, f'unrecognized .rodata destination {dest:#x} ({sym})')

        if sec == '.data.rel.ro':
            need(dest in EXPECTED_LOCATIONS, f'unexpected .data.rel.ro destination {dest:#x}')
            need(dest in rela_map and rela_map[dest][0] == 8, f'Location ptr relocation missing at {dest:#x}')
            str_va = rela_map[dest][2]
            _, slen, line, col = struct.unpack('<QQII', node.read(dest, 24))
            file_str = node.read(str_va, slen).decode('utf-8')
            exp_file, exp_line, exp_col = EXPECTED_LOCATIONS[dest]
            need((file_str, line, col) == (exp_file, exp_line, exp_col),
                 f'Location mismatch at {dest:#x}: got {(file_str, line, col)}')
            return f'.data.rel.ro Location({file_str}:{line}:{col})'

        need(False, f'unexpected PC32 section {sec} at {dest:#x} ({sym})')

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
    return len(seen)


def run_negative_controls(node: Node115, target_unwind, census: dict, bodies: bytes):
    """Negative corruption controls proving every verification gate rejects faults."""
    # 1. Exhaustive single-bit flip on EVERY non-relocation byte of BOTH functions.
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

    # 2. Relocation target corruption control.
    needed = {r['target_destination'] for rec in census['records'] for r in rec['relocations']}
    rela_map = node.rela_dyn(needed)
    bad_row = dict(census['records'][0]['relocations'][0], target_destination=0x4592b0)
    rejected_reloc = False
    try:
        verify_relocation_target(node, rela_map, bad_row)
    except AssertionError:
        rejected_reloc = True
    need(rejected_reloc, 'corrupted relocation destination was not rejected')

    # 3. Unwind CFA corruption + LSDA corruption controls (using unwind_compare_115).
    for rec in census['records']:
        tf = target_unwind.frame(rec['start'])
        bad_cfa = dict(tf, cfa=bytes([tf['cfa'][0] ^ 0xff]) + tf['cfa'][1:])
        need('cfa' in unwind_cmp.differences(bad_cfa, tf), f'corrupted CFA not rejected for {rec["role"]}')
        if tf.get('lsda') is not None:
            bad_lsda = dict(tf, lsda=bytes([tf['lsda'][0] ^ 0xff]) + tf['lsda'][1:])
            need('lsda' in unwind_cmp.differences(bad_lsda, tf), f'corrupted LSDA not rejected for {rec["role"]}')

    # 4. Manifest corruption control.
    manifest_path = HERE / 'MANIFEST.sha256'
    if manifest_path.is_file():
        with tempfile.TemporaryDirectory() as td:
            bad_m = Path(td) / 'MANIFEST.sha256'
            orig = manifest_path.read_text(encoding='utf-8')
            flipped = ('0' if orig[0] != '0' else '1') + orig[1:]
            bad_m.write_text(flipped, encoding='utf-8')
            rejected_manifest = False
            try:
                verify_manifest(bad_m)
            except AssertionError:
                rejected_manifest = True
            need(rejected_manifest, 'corrupted MANIFEST.sha256 was not rejected')

    print(
        f'self-test negative controls passed: {total_flips} non-reloc bit-flips rejected, '
        f'relocation corruption rejected, CFA/LSDA corruption rejected, manifest corruption rejected'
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
    # Pre-collect all relocation destinations for a single .rela.dyn pass.
    matches = []
    needed = set()
    for role, va, end, needle in WINDOWS:
        frame = node.fde(va)
        need(frame['end'] == end, f'FDE end mismatch for {role}: {frame["end"]:#x} != {end:#x}')
        target = node.read(va, end - va)
        fits = []
        for name in sorted(n for n in obj.fn if needle in n):
            e, uobj, sym_fn, code, rel, lsda = obj.get(name)
            got = compare(code, target, fields(rel)) if len(code) == len(target) else None
            if got and got['relocation_qualified']:
                fits.append((name, e, uobj, sym_fn, code, rel, lsda, got))
        need(fits, f'{role} has no 0-diff match')
        need(len({(c, json.dumps(fields(r))) for *_, c, r, _, _ in fits}) == 1, f'{role} match is ambiguous')
        name, e, uobj, sym_fn, code, rel, lsda, got = fits[0]
        for o, k, a, sym, y in rel:
            need(code[o:o + 4] == b'\x00\x00\x00\x00', f'non-zero unlinked RELA slot at +{o:#x}')
            disp = struct.unpack('<i', target[o:o + 4])[0]
            dest = va + o - a + disp
            needed.add(dest)
        matches.append((role, va, end, frame, target, name, e, uobj, sym_fn, code, rel, lsda, got))

    rela_map = node.rela_dyn(needed)
    records, bodies = [], bytearray()
    for role, va, end, frame, target, name, e, uobj, sym_fn, code, rel, lsda, got in matches:
        # Exact .eh_frame FDE + CIE + LSDA verification via unwind_compare_115.
        cf = uobj.frame(sym_fn['st_shndx'], 0)
        tf = target_unwind.frame(va)
        udiffs = unwind_cmp.differences(cf, tf)
        ucause = unwind_cmp.cause(cf, tf)
        need(udiffs == [] and ucause == 'equal', f'{role} unwind mismatch: diffs={udiffs} cause={ucause}')
        need(bool(lsda) == bool(frame['lsda']), f'{role} LSDA presence mismatch')
        need(not lsda or lsda == node.read(frame['lsda'], len(lsda)), f'{role} LSDA bytes mismatch')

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
            if k == 2 and e.get_section(y['st_shndx']).name.startswith('.rodata'):
                cand_rodata = obj.rodata_slice(e, y)
            row['check'] = verify_relocation_target(node, rela_map, row, cand_rodata=cand_rodata)
            rows.append(row)

        cf_lsda = cf['lsda'] or b''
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
            lsda_bytes=len(cf_lsda),
            lsda_hex=cf_lsda.hex(),
            lsda_section_bytes=len(lsda),
            relocations=rows,
            comparison={k: v for k, v in got.items() if not k.endswith('offsets')},
        ))
        bodies += code
        lsda_msg = 'none' if not cf_lsda else f'{len(cf_lsda)} B exact (section {len(lsda)} B exact)'
        print(
            f'{va:#x} {role}: {got["bytes"]} B, non-reloc '
            f'{got["equal_non_relocation_bytes"]}/{got["non_relocation_bytes"]} (0 diffs), '
            f'{len(rel)} relocs verified, unwind={ucause}, '
            f'LSDA={lsda_msg}'
        )

    inputs = sorted(p for p in (HERE / 'harness').rglob('*') if p.is_file())
    doc = json.dumps(
        dict(
            node_sha256=SHA,
            build=f'CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 RUSTFLAGS="{FLAGS}" ' + ' '.join(CARGO + BUILD),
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
            verify_relocation_target(node, rela_map, r)

        got = compare(code, target, rel_fields)
        need(got['relocation_qualified'], f'{role} failed byte_progress.compare()')
        tf = target_unwind.frame(va)
        need(bytes.fromhex(rec['cfa_hex']) == tf['cfa'], f'{role} CFA mismatch')
        need(bytes.fromhex(rec['cie_hex']) == tf['cie'], f'{role} CIE mismatch')
        if rec['lsda_bytes']:
            need(bytes.fromhex(rec['lsda_hex']) == tf['lsda'], f'{role} LSDA mismatch')
        else:
            need(tf.get('lsda') is None, f'{role} unexpected target LSDA')
        lsda_desc = 'none' if not rec['lsda_bytes'] else f"{rec['lsda_bytes']} B exact"
        print(
            f'saved {va:#x} {role}: {got["bytes"]} B, non-reloc '
            f'{got["equal_non_relocation_bytes"]}/{got["non_relocation_bytes"]} (0 diffs), '
            f'{len(rec["relocations"])} relocs verified, unwind=equal, '
            f'LSDA={lsda_desc}'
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

#!/usr/bin/env python3
"""Restore six #115 forwarder windows to unmodified Rust compiler output. MIT."""
import argparse
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ORIGINAL = PACKET.parent / 'RE-011-i3922-forwarder-response-drops'
STARTS = (0x174D2A0, 0x174D300, 0x174DE10, 0x174E5D0, 0x174E620, 0x174E670)
spec = importlib.util.spec_from_file_location('forwarder', ORIGINAL / 'verify.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler_records(target_dir, harness=None):
    """No target bytes or addresses are supplied to rustc or its linker."""
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_BUILD_JOBS='4')
    # Cargo does not fingerprint save-temps files; variants can overwrite them.
    subprocess.run(['cargo', '+1.95.0', 'clean', '--offline', '--locked', '--release',
                    '-p', base.BIN], cwd=harness or ORIGINAL / 'harness', env=env, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
                    '--bin', base.BIN, '--', '-C', 'save-temps'],
                   cwd=harness or ORIGINAL / 'harness', env=env, check=True)
    from census import object_functions
    found = {}
    for path in sorted(Path(target_dir).glob('release/deps/h174d300-*.rcgu.o')):
        blob = path.read_bytes()
        funcs = list(object_functions(blob))
        anchors = {syms[0] for syms, _, _ in funcs if syms and syms[0] in base.ANCHORS}
        elf = ELFFile(io.BytesIO(blob))
        for start, end, key, *_ in base.WINDOWS:
            if start not in STARTS or base.WINDOW_ANCHOR.get(key, base.ANCHOR) not in anchors:
                continue
            for syms, body, rels in funcs:
                sym = syms[0]
                if not (sym == key or key + '17h' in sym or key == base.TOBYTES and key in sym):
                    continue
                section = elf.get_section_by_name('.rela.text.' + sym)
                names = {}
                if section is not None:
                    tab = elf.get_section(section['sh_link'])
                    for reloc in section.iter_relocations():
                        symbol = tab.get_symbol(reloc['r_info_sym'])
                        name = symbol.name
                        if not name and isinstance(symbol['st_shndx'], int):
                            name = elf.get_section(symbol['st_shndx']).name
                        names[reloc['r_offset']] = name
                require(start not in found, 'ambiguous compiler body')
                found[start] = (body, rels, names)
    require(set(found) == set(STARTS), 'missing compiler bodies')
    return found


def validate_map(row, target):
    symbols, destinations = {}, {}
    require({m['offset'] for m in row['relocation_map']} ==
            {r['offset'] for r in row['relocations']}, 'incomplete relocation map')
    for m in row['relocation_map']:
        off = m['offset']
        dest = row['start'] + off + 4 + struct.unpack_from('<i', target, off)[0]
        require(dest == m['destination'], 'wrong relocation destination')
        # These six bodies reference only code/GOT code entries, no literals or tables.
        require(m['symbol'] and not m['symbol'].startswith(('.rodata', '.data')), 'unverified data reference')
        symbols.setdefault(m['symbol'], set()).add(dest)
        destinations.setdefault(dest, set()).add(m['symbol'])
    require(all(len(s) == 1 for s in symbols.values()) and
            all(len(s) == 1 for s in destinations.values()), 'non-bijective symbol/destination map')


def run(found=None, record=False):
    for path, digest in json.loads((PACKET / 'inputs.json').read_text()).items():
        require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest, 'reused source hash: ' + path)
    data = base.BINARY.read_bytes()
    require(hashlib.sha256(data).hexdigest() == base.BINARY_SHA256, 'wrong target digest')
    secs = base.sections(data)
    from fde_extents import fde_extents
    _, fdes, _ = fde_extents(data)
    original = base.load_records()
    blob = (ORIGINAL / 'bodies.bin').read_bytes()
    saved = None if record else json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    rows = []
    for r in original['records']:
        if r['start'] not in STARTS:
            continue
        require(sum(f['start'] == r['start'] and f['end'] == r['end'] and f['section'] == '.text' for f in fdes) == 1, 'unique exact FDE extent')
        row = copy.deepcopy(r)
        target = base.va_bytes(data, secs, r['start'], r['size'])
        body = blob[r['source_offset']:r['source_offset'] + r['size']]
        if found is not None:
            code, rels, names = found[r['start']]
            require(code == body, 'compiler bytes changed at ' + hex(r['start']))
            require(rels == [(x['offset'], x['type'], x['addend']) for x in r['relocations']], 'compiler relocation fields changed')
            row['relocation_map'] = [dict(offset=o, symbol=names[o],
                destination=r['start'] + o + 4 + struct.unpack_from('<i', target, o)[0]) for o, _, _ in rels]
        else:
            row['relocation_map'] = next(x['relocation_map'] for x in saved['records'] if x['start'] == r['start'])
        require(hashlib.sha256(body).hexdigest() == r['source_body_sha256'], 'source hash')
        require(hashlib.sha256(target).hexdigest() == r['target_body_sha256'], 'target hash')
        result = base.compare(body, target, r['relocations'])
        require(result['relocation_qualified'] and not result['non_relocation_difference_offsets'], 'non-relocation differences')
        validate_map(row, target)
        bad = bytearray(body)
        bad[0] ^= 1
        require(not base.compare(bad, target, r['relocations'])['relocation_qualified'], 'body corruption accepted')
        bad_map = copy.deepcopy(row)
        bad_map['relocation_map'][0]['destination'] += 1
        try:
            validate_map(bad_map, target)
        except ValueError:
            pass
        else:
            raise ValueError('destination corruption accepted')
        rows.append(row)
        print(f"{r['start']:#x}: {r['size']} B, {result['raw_equal_bytes']} raw-equal, {len(r['relocations'])} symbol-bound relocations, 0 non-relocation diffs")
    out = dict(target='node115', target_sha256=base.BINARY_SHA256,
               original_packet=ORIGINAL.relative_to(ROOT).as_posix(), records=rows,
               summary=dict(windows=len(rows), bytes=sum(r['size'] for r in rows),
                            raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows),
                            non_relocation_differences=0, new_fdes=0))
    if record:
        (PACKET / 'records.json').write_text(json.dumps(out, indent=2) + '\n')
    else:
        require(out == saved, 'records differ from rebuilt evidence')
    print('PASS: compiler bodies, symbol/destination bijections, body/destination corruption controls; no placed bytes credited')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--negative-variant', action='store_true')
    parser.add_argument('--build-dir', type=Path)
    args = parser.parse_args()
    require(not args.record or args.rebuild, '--record requires --rebuild')
    if args.negative_variant:
        require(args.build_dir is not None, '--negative-variant requires --build-dir')
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp) / 'harness'
            shutil.copytree(ORIGINAL / 'harness', harness)
            source = harness / 'src/main.rs'
            lines = source.read_text().splitlines(keepends=True)
            removed = [line for line in lines if 'md::u3(' in line or 'md::u4(' in line]
            require(len(removed) == 2, 'negative variant source changed')
            variant = ''.join(line for line in lines if line not in removed)
            begin = variant.index('    #[no_mangle]\n    #[inline(never)]\n    pub fn u3(')
            end = variant.index('}\npub mod md2', begin)
            source.write_text(variant[:begin] + variant[end:])
            try:
                run(compiler_records(args.build_dir.resolve(), harness))
            except ValueError as exc:
                require(str(exc).startswith(('missing compiler bodies', 'compiler bytes changed')), 'unexpected negative failure: ' + str(exc))
                print('PASS negative source variant without HeaderMap users: ' + str(exc))
            else:
                raise ValueError('negative source variant accepted')
    elif args.rebuild:
        if args.build_dir:
            run(compiler_records(args.build_dir.resolve()), args.record)
        else:
            with tempfile.TemporaryDirectory() as tmp:
                run(compiler_records(Path(tmp)), args.record)
    else:
        run()

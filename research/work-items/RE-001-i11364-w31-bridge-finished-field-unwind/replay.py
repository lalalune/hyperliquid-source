#!/usr/bin/env python3
"""MIT. Offline fresh-build comparison; run from repository root. Never executes ELF inputs."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tarfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / 'RE-011-node115-bridge-identity-batch-12'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 'ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf'
STARTS = [0x293ece0, 0x44f7d10, 0x5b684f0]
sys.path.insert(0, str(ROOT / 'tools'))
from elftools.elf.elffile import ELFFile
from elf_index import sections, unwind_index
from fde_extents import eh_frame_records, parse_cie


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def record(data, offset):
    size = struct.unpack_from('<I', data, offset)[0] + 4
    require(8 <= size <= len(data) - offset, 'record bounds')
    return data[offset:offset + size]


def normalize(raw):
    # Resolve and check these two fields BEFORE masking: CIE delta and PC-relative start.
    return raw[:4] + bytes(8) + raw[12:]


def compatible(source, source_cie, target, target_cie, fde_va, cie_va, start):
    return (fde_va + 4 - struct.unpack_from('<I', target, 4)[0] == cie_va
            and fde_va + 8 + struct.unpack_from('<i', target, 8)[0] == start
            and struct.unpack_from('<I', target, 12)[0] == 298
            and target[16] == 0
            and source_cie == target_cie
            and normalize(source) == normalize(target))


def object_frame(data):
    elf = ELFFile(io.BytesIO(data))
    eh = elf.get_section_by_name('.eh_frame')
    syms = elf.get_section_by_name('.symtab')
    symbol, = [s for s in syms.iter_symbols() if s.name == 'finished']
    idx = symbol['st_shndx']
    require(symbol['st_value'] == 0 and symbol['st_size'] == 298, 'finished symbol bounds')
    rels = list(elf.get_section_by_name('.rela.eh_frame').iter_relocations())
    hits = []
    for rel in rels:
        sym = syms.get_symbol(rel['r_info_sym'])
        if sym['st_shndx'] == idx:
            hits.append((rel, sym))
    (rel, sym), = hits
    off = rel['r_offset'] - 8
    raw = record(eh.data(), off)
    cie_off = off + 4 - struct.unpack_from('<I', raw, 4)[0]
    cie = record(eh.data(), cie_off)
    require(rel['r_info_type'] == 2 and rel['r_addend'] == sym['st_value'] == 0,
            'R_X86_64_PC32 to finished section +0')
    require(raw[8:12] == bytes(4), 'unapplied PC relocation')
    require(sum(off <= r['r_offset'] < off + len(raw) for r in rels) == 1,
            'unexpected FDE relocation')
    parsed = parse_cie(eh.data(), cie_off, cie_off + 8, cie_off + len(cie), 0, 0)
    require(parsed['augmentation'] == 'zR' and parsed['personality_slot'] is None
            and parsed['lsda_encoding'] is None, 'object CIE scope')
    return raw, cie, dict(section='.eh_frame', section_offset=off,
                         file_offset=eh['sh_offset'] + off, cie_section_offset=cie_off,
                         cie_file_offset=eh['sh_offset'] + cie_off,
                         pc_relocation=dict(offset=rel['r_offset'], type=2, addend=0,
                                            symbol_section='.text.finished', symbol_value=0)), elf.get_section(idx).data()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true', help='write measured JSON, otherwise require exact replay')
    args = parser.parse_args()
    os.chdir(ROOT)
    os.environ['CARGO_BUILD_JOBS'] = '2'
    spec = importlib.util.spec_from_file_location('bridge_finished', PRIOR / 'verify.py')
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == SHA, 'target digest')
    cies, fdes = eh_frame_records(image)
    by_start = {f['start']: f for f in fdes}
    secs = {s['name']: s for s in sections(image)}
    def section(name):
        s = secs[name]
        return image[s['offset']:s['offset'] + s['size']], s['address']
    def offset(va, name):
        s = secs[name]
        require(s['address'] <= va < s['address'] + s['size'], 'VA section binding')
        return s['offset'] + va - s['address']
    text, text_va = section('.text')
    predictions = bridge.predict(bytearray(text), text_va, *section('.rodata'),
                                 {f['start']: f['end'] for f in fdes})
    require([p['start'] for p in predictions] == STARTS, 'three bridge parent bindings')
    (ROOT / 'work').mkdir(exist_ok=True)
    snapshots = []
    # Pin the build source so replay survives integration onto a newer main tree.
    archive = subprocess.check_output(['git', 'archive', BASE, 'src'], cwd=ROOT)
    with tempfile.TemporaryDirectory(prefix='w31-base-', dir=ROOT / 'work') as temp:
        source_root = Path(temp)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(source_root, filter='data')
        bridge.ROOT = source_root
        for number in range(2):
            build = source_root / ('build-' + str(number))
            body, relocations = bridge.compile_field(build)
            obj = (build / 'probe.o').read_bytes()
            raw, cie, obj_binding, extracted = object_frame(obj)
            require(body == extracted, 'body bound to unwind section relocation')
            snapshots.append((sha(obj), body, relocations, raw, cie, obj_binding))
        metadata = json.loads(subprocess.check_output(
            ['cargo','+1.95.0','metadata','--offline','--locked','--format-version','1',
             '--manifest-path','src/bridge/Cargo.toml'], cwd=source_root, text=True))
        source_hashes = {}
        for pkg in metadata['packages']:
            manifest = Path(pkg['manifest_path'])
            require(manifest.is_relative_to(source_root), 'dependency outside repository snapshot')
            for path in manifest.parent.rglob('*'):
                if (path.is_file() and (path.suffix == '.rs' or path.name in ('Cargo.toml','Cargo.lock'))
                        and 'target' not in path.relative_to(manifest.parent).parts):
                    source_hashes[str(path.relative_to(source_root))] = sha(path.read_bytes())
    bridge.ROOT = ROOT
    require(snapshots[0] == snapshots[1], 'two independent builds differ')
    obj_sha, body, relocations, raw, cie, obj_binding = snapshots[0]
    _, header = unwind_index(image)
    headers = {h['start']: h for h in header}
    rows = []
    for pred in predictions:
        start = pred['start']; fde = by_start[start]
        foff = offset(fde['fde'], '.eh_frame'); coff = offset(fde['cie'], '.eh_frame')
        target, target_cie = record(image, foff), record(image, coff)
        require(fde['end'] - start == 298 and fde['lsda'] is None, 'target range/LSDA')
        require(cies[fde['cie']]['augmentation'] == 'zR'
                and cies[fde['cie']]['personality_slot'] is None, 'target CIE scope')
        target_body = text[start-text_va:fde['end']-text_va]
        placed = bridge.trackers.place(body, relocations, start, pred['bindings'])
        require(placed == target_body, 'fresh body with bound compiler relocations')
        require(compatible(raw, cie, target, target_cie, fde['fde'], fde['cie'], start),
                'unwind comparison')
        controls = []
        # Each normalization field is tested through its binding check as well.
        for label, position in [('cie_delta', 4), ('pc_start', 8), ('range', 12),
                                ('augmentation_length', 16), ('cfi_opcode', 17), ('padding', 59)]:
            mutated = bytearray(target); mutated[position] ^= 1
            require(not compatible(raw, cie, mutated, target_cie, fde['fde'], fde['cie'], start), label)
            controls.append(label)
        bad_cie = bytearray(target_cie); bad_cie[13] ^= 1
        require(not compatible(raw, cie, target, bad_cie, fde['fde'], fde['cie'], start), 'CIE data alignment')
        controls.append('cie_data_alignment')
        require(not compatible(raw, cie, target, target_cie, fde['fde'], fde['cie'], start+1), 'wrong start')
        controls.append('wrong_function_start')
        for role in pred['bindings']:
            require(bridge.trackers.place(body, relocations, start,
                    {**pred['bindings'], role: pred['bindings'][role]+1}) != target_body,
                    'body binding shift')
            controls.append('body_binding_' + role)
        h = headers[start]
        require(h['fde'] == fde['fde'], 'header lookup')
        hoff = secs['.eh_frame_hdr']['offset'] + 12 + h['index'] * 8
        rows.append(dict(start=hex(start), end=hex(fde['end']), body_file_offset=offset(start, '.text'),
                         parent_binding=pred, target_body_sha256=sha(target_body), body_relocated_equal=True,
                         body_raw_differing_offsets=[i for i,(a,b) in enumerate(zip(body,target_body)) if a!=b],
                         target_fde_va=hex(fde['fde']), target_fde_file_offset=foff,
                         target_cie_va=hex(fde['cie']), target_cie_file_offset=coff,
                         target_fde_hex=target.hex(), target_cie_hex=target_cie.hex(),
                         raw_fde_equal=raw == target, normalized_fde_equal=normalize(raw)==normalize(target),
                         raw_fde_differing_offsets=[i for i,(a,b) in enumerate(zip(raw,target)) if a!=b],
                         cie_raw_equal=cie==target_cie, cfi_including_padding_equal=raw[17:]==target[17:],
                         lsda=None, personality=None, header_index=h['index'], header_file_offset=hoff,
                         header_raw_hex=image[hoff:hoff+8].hex(), controls_rejected=controls))
    # Hash local licensed build dependencies and comparator inputs, rather than trusting revision labels.
    inputs = set()
    for name in ('RE-011-node115-bridge-identity-batch-10','RE-011-node115-bridge-identity-batch-11',
                 'RE-011-node115-bridge-identity-batch-12'):
        inputs.add(HERE.parent / name / 'verify.py')
    inputs.add(PRIOR / 'probe.rs')
    inputs.update(ROOT / 'tools' / name for name in ('fde_extents.py','elf_index.py','byte_progress.py'))
    result = dict(target_sha256=SHA, component='bridge', task='RE-001', issues=[11364,3929],
                  tools=dict(rustc=command(['rustc','+1.95.0','--version','--verbose']),
                             cargo=command(['cargo','+1.95.0','--version']),
                             python=sys.version.split()[0], pyelftools=__import__('elftools').__version__,
                             binutils=command(['readelf','--version']).splitlines()[0]),
                  cargo_command=['cargo','+1.95.0','build','--release','--offline','--locked',
                                 '--manifest-path','src/bridge/Cargo.toml','--target-dir','<fresh work directory>'],
                  rustc_flags=bridge.FLAGS, build_jobs=2, source_probe=str((PRIOR/'probe.rs').relative_to(ROOT)),
                  input_sha256={**source_hashes, **{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in sorted(inputs)}},
                  two_fresh_objects_identical=True, object_sha256=obj_sha,
                  object_symbol='finished', object_binding=obj_binding, object_fde_hex=raw.hex(),
                  object_cie_hex=cie.hex(), object_body_sha256=sha(body), body_relocations=relocations,
                  normalization=dict(masked_fde_offsets=list(range(4,12)),
                                     reason='CIE record delta and relocated PC start, separately validated',
                                     masked_cie_offsets=[], cfi_padding_preserved=True),
                  functions=rows,
                  totals=dict(functions=3, fde_bytes=3*len(raw), unique_cie_bytes=len(cie),
                              raw_equal_fdes=sum(r['raw_fde_equal'] for r in rows),
                              normalized_equal_fdes=3, raw_equal_cies=1, lsda_records=0,
                              cfi_bytes_including_padding_per_fde=len(raw)-17,
                              controls_rejected=sum(len(r['controls_rejected']) for r in rows)))
    encoded = json.dumps(result, indent=2, sort_keys=True) + '\n'
    dest = HERE / 'measurements.json'
    if args.write:
        dest.write_text(encoded, encoding="utf-8")
    require(dest.read_text(encoding="utf-8") == encoded, 'committed measurements drift')
    if not args.write:
        subprocess.run([sys.executable, '-B', str(HERE / 'check_main.py')], cwd=ROOT, check=True)
    print(json.dumps(result['totals'], sort_keys=True))
    print('PASS: two fresh offline builds, body bindings, FDE/CIE comparisons, header lookups and corruption controls')


if __name__ == '__main__':
    main()

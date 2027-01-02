#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build authored Rust data only; read, never execute, captured node #115."""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS = ['--crate-name', 'verneed', '--crate-type=lib', '--emit=obj', '--edition=2021',
         '--target=x86_64-unknown-linux-gnu', '-Copt-level=2', '-Cpanic=abort', '-Ccodegen-units=1']

def sha(data): return hashlib.sha256(data).hexdigest()
def run(args): return subprocess.check_output(args, text=True).strip()
def compare(expected, actual):
    return {'target_size': len(expected), 'rebuilt_size': len(actual),
            'raw_equal_bytes': sum(a == b for a, b in zip(expected, actual)),
            'mismatches': [{'offset': i, 'target': expected[i] if i < len(expected) else None,
                            'rebuilt': actual[i] if i < len(actual) else None}
                           for i in range(max(len(expected), len(actual)))
                           if i >= len(expected) or i >= len(actual) or expected[i] != actual[i]]}

def string_offset(strings, name):
    needle = name.encode('ascii') + b'\0'
    offsets = [i for i in range(len(strings)) if strings.startswith(needle, i)]
    if len(offsets) != 1:
        raise ValueError(f'expected exactly one string location for {name!r}, got {offsets}')
    return offsets[0]

def compile_object(requirements, strings, directory):
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PACKET/'verneed.rs', directory/'verneed.rs')
    size = 16 * (len(requirements) + sum(len(lib['entries']) for lib in requirements))
    lines = [f'const SIZE: usize = {size};', 'const LIBRARIES: &[Library] = &[']
    for lib in requirements:
        lines.append('Library { string_offset: %d, revision: %d, versions: &[' %
                     (string_offset(strings, lib['file']), lib['revision']))
        for entry in lib['entries']:
            lines.append('Version { name: b"%s", index: %d, flags: %d, string_offset: %d },' %
                         (entry['name'], entry['index'], entry['flags'], string_offset(strings, entry['name'])))
        lines.append(']},')
    lines.append('];')
    (directory/'inputs.rs').write_text('\n'.join(lines)+'\n')
    subprocess.run(['rustc', *FLAGS, str(directory/'verneed.rs'), '-o', str(directory/'verneed.o')], check=True)
    obj = (directory/'verneed.o').read_bytes()
    elf = ELFFile(io.BytesIO(obj))
    section = elf.get_section_by_name('.rodata.node115_verneed')
    if not (section is not None):
        raise AssertionError()
    if not (section['sh_addralign'] == 4):
        raise AssertionError()
    symbols = elf.get_section_by_name('.symtab').get_symbol_by_name('NODE115_VERNEED')
    if not (len(symbols) == 1 and symbols[0]['st_value'] == 0 and symbols[0]['st_size'] == size):
        raise AssertionError()
    section_index = next(i for i, s in enumerate(elf.iter_sections()) if s.name == section.name)
    relocs = [dict(r.entry) for s in elf.iter_sections() if isinstance(s, RelocationSection)
              and s['sh_info'] == section_index for r in s.iter_relocations()]
    if not (not relocs):
        raise AssertionError(relocs)
    return section.data(), sha(obj), relocs

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    if not (sha(target) == DIGEST):
        raise AssertionError('target digest mismatch')
    elf = ELFFile(io.BytesIO(target))
    section = elf.get_section_by_name('.gnu.version_r')
    original = section.data()
    strings = elf.get_section_by_name('.dynstr').data()
    requirements = json.loads((PACKET/'requirements.json').read_text())
    scratch = PACKET/'.replay'
    candidate, object_sha, object_relocations = compile_object(requirements, strings, scratch/'a')
    second, second_sha, _ = compile_object(requirements, strings, scratch/'b')
    if not (candidate == second and object_sha == second_sha):
        raise AssertionError('two builds differ')
    comparison = compare(original, candidate)
    if not (not comparison['mismatches']):
        raise AssertionError(comparison)
    addr, size = section['sh_addr'], section['sh_size']
    # All target relocation entries are inspected, including PLT entries. A width
    # of 16 conservatively catches any preceding relocation overlapping the range.
    relocations = [dict(r.entry) for s in elf.iter_sections() if isinstance(s, RelocationSection)
                   for r in s.iter_relocations() if addr-15 <= r['r_offset'] < addr+size]
    if not (not relocations):
        raise AssertionError(relocations)
    tags = {tag.entry.d_tag: tag.entry.d_val for tag in elf.get_section_by_name('.dynamic').iter_tags()}
    if not (tags['DT_VERNEED'] == addr and tags['DT_VERNEEDNUM'] == len(requirements)):
        raise AssertionError()
    fields = []
    aux = len(requirements)*16
    for i, lib in enumerate(requirements):
        header = i*16
        fields.append({'offset': header, 'kind': 'Verneed', 'owner': lib['file'],
                       'target_hex': original[header:header+16].hex(),
                       'rebuilt_hex': candidate[header:header+16].hex()})
        for e in lib['entries']:
            fields.append({'offset': aux, 'kind': 'Vernaux', 'owner': lib['file'], 'version': e['name'],
                           'index': e['index'], 'target_hex': original[aux:aux+16].hex(),
                           'rebuilt_hex': candidate[aux:aux+16].hex()})
            aux += 16
    # Comparator controls cover every byte and both extent boundaries.
    for i in range(size):
        corrupt = bytearray(candidate); corrupt[i] ^= 1
        diffs = compare(original, corrupt)['mismatches']
        if not (len(diffs) == 1 and diffs[0]['offset'] == i):
            raise AssertionError()
    if not (compare(original, candidate[:-1])['mismatches']):
        raise AssertionError()
    if not (compare(original, candidate+b'\0')['mismatches']):
        raise AssertionError()
    changed = copy.deepcopy(requirements)
    changed[0]['entries'][0]['index'] ^= 1
    changed_data, _, _ = compile_object(changed, strings, scratch/'changed_index')
    index_control = compare(original, changed_data)
    if not ([d['offset'] for d in index_control['mismatches']] == [7*16+6]):
        raise AssertionError()
    changed = copy.deepcopy(requirements)
    changed[0]['entries'][0]['name'] = 'GLIBCXX_3.4.9'
    changed_data, _, _ = compile_object(changed, strings, scratch/'changed_name')
    name_control = compare(original, changed_data)
    if not (name_control['mismatches'] and all(112 <= d['offset'] < 116 or 120 <= d['offset'] < 124
                                            for d in name_control['mismatches'])):
        raise AssertionError()
    try: string_offset(strings, 'absent_version_w46')
    except ValueError: pass
    else: raise AssertionError('missing string accepted')
    result = {'target_sha256': DIGEST, 'section': section.name, 'va': hex(addr),
              'file_offset': hex(section['sh_offset']), 'size': size,
              'section_metadata': {'target_alignment': section['sh_addralign'], 'rebuilt_alignment': 4,
                                   'target_type': section['sh_type'], 'rebuilt_type': 'SHT_PROGBITS',
                                   'scope': 'payload only; final ELF section headers not reconstructed'},
              'semantic_input_sha256': sha((PACKET/'requirements.json').read_bytes()),
              'dynstr_layout_input_sha256': sha(strings), 'source_sha256': sha((PACKET/'verneed.rs').read_bytes()),
              'target_section_sha256': sha(original), 'rebuilt_section_sha256': sha(candidate),
              'object_sha256': object_sha, 'two_builds_identical': True,
              'comparison': comparison, 'normalized_bytes': 0, 'normalization_masks': [],
              'object_relocations': object_relocations, 'target_relocations': relocations,
              'dynamic_binding': {'DT_VERNEED': hex(tags['DT_VERNEED']), 'DT_VERNEEDNUM': tags['DT_VERNEEDNUM']},
              'field_provenance_bytes': {'computed_hash_counts_and_links': 494, 'captured_semantic_revision_flags_and_indices': 226, 'external_dynstr_offsets': 240},
              'libraries': len(requirements), 'versions': sum(len(x['entries']) for x in requirements),
              'controls': {'single_byte_mutations_rejected': size, 'truncation_rejected': True,
                           'extension_rejected': True, 'missing_name_rejected': True,
                           'changed_index': index_control, 'changed_name': name_control},
              'tools': {'rustc': run(['rustc', '-Vv']), 'python': sys.version.split()[0],
                        'pyelftools': elftools.__version__, 'readelf': run(['readelf', '--version']).splitlines()[0]},
              'rustc_options': FLAGS, 'records': sorted(fields, key=lambda r:r['offset'])}
    output = json.dumps(result, indent=2)+'\n'
    if args.record:
        (PACKET/'measurements.json').write_text(output)
        (PACKET/'rebuilt.bin').write_bytes(candidate)
        raw = run(['readelf', '-x', '.gnu.version_r', str(ROOT/'artifacts/node/115/hl-node')])+'\n'
        (PACKET/'readelf-hex.txt').write_text(raw)
    else:
        if not (json.loads((PACKET/'measurements.json').read_text()) == result):
            raise AssertionError('measurement drift')
        if not ((PACKET/'rebuilt.bin').read_bytes() == candidate):
            raise AssertionError('rebuilt bytes drift')
    print(json.dumps({k: result[k] for k in ['section', 'size', 'libraries', 'versions', 'comparison',
                                            'two_builds_identical', 'target_relocations', 'object_relocations']}))

if __name__ == '__main__': main()

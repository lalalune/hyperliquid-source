#!/usr/bin/env python3
"""Authenticate node115 spot-iterator-inner-rollover; static reads only, no capture execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BODIES = {'iterator': (36388160, 36388607, 17739664, '1f7d3bc726c00bf70a7656ef7c9a2fb9669199837da986e8222a293f484264e4')}
SLOTS = {105042448: 4402031, 105772576: 23596223}
SUPPORT = {}
LITERALS = {'source_0x432b6f': (4402031, b'l1/src/spot_meta.rs'), 'location_0x642d210': (105042456, b'\x13\x00\x00\x00\x00\x00\x00\x00N\x02\x00\x00\x19\x00\x00\x00')}
IMPORTS = {105772296: (7, 'memcpy')}
INCOMING = {'iterator': []}
# Image/export helpers adapted from MIT-authored packets #2111, #2141, #2154 and #2184/#2200.
# All target spans, constants and semantic deductions below are newly measured.
def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.data = bytes(data) if type(data) is bytearray else data
        self.sections = sections(self.data)
        names = [s['name'] for s in self.sections]
        require(len(names) == len(set(names)), 'duplicate section names')

    def off(self, va, size=1):
        matches = [s for s in self.sections if s['type'] != 8 and
                   s['address'] <= va and va + size <= s['address'] + s['size']]
        require(len(matches) == 1, 'ambiguous or unbacked VA')
        return matches[0]['offset'] + va - matches[0]['address']

    def get(self, va, size):
        offset = self.off(va, size)
        raw = self.data[offset:offset + size]
        require(len(raw) == size, 'truncated VA bytes')
        return raw

    def relocs(self):
        sec, = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(sec['size'] % 24 == 0, 'partial RELA record')
        result = {}
        for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', self.data, off)
            require(slot not in result, 'duplicate relocation slot')
            result[slot] = (info, addend, off)
        return result


def export_rows(image, name, start, end):
    """Require byte-complete independent exports with equal instruction starts."""
    providers = []
    for provider in ('gnu', 'llvm'):
        cursor, rows = start, []
        for line in (PACKET / f'{name}.{provider}.txt').read_text().splitlines():
            match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
            if not match:
                continue
            va, raw, asm = int(match[1], 16), bytes.fromhex(match[2]), match[3].strip()
            require(va == cursor and va + len(raw) <= end, 'export range: ' + name)
            require(image.get(va, len(raw)) == raw, 'export bytes: ' + name)
            if asm:
                # LLVM 18 prints LOCK as a separate one-byte pseudo-instruction.
                # Join only a literal F0/lock row to its immediately adjacent opcode.
                if rows and rows[-1][1] == b'\xf0' and rows[-1][2] == 'lock':
                    prefix_va, prefix, _ = rows.pop()
                    require(prefix_va + 1 == va, 'noncontiguous LOCK prefix')
                    rows.append((prefix_va, prefix + raw, 'lock ' + asm))
                else:
                    rows.append((va, raw, asm))
            else:
                require(bool(rows), 'orphan export continuation')
                a, previous, text = rows[-1]
                rows[-1] = (a, previous + raw, text)
            cursor += len(raw)
        require(cursor == end, 'incomplete export: ' + name)
        providers.append(rows)
    require([(a, b) for a, b, _ in providers[0]] == [(a, b) for a, b, _ in providers[1]],
            'independent decoder boundaries differ: ' + name)
    return providers[0]


def call_candidates(image, target, prefix):
    text, = [s for s in image.sections if s['name'] == '.text']
    raw = image.data[text['offset']:text['offset'] + text['size']]
    pos, found = 0, []
    while True:
        pos = raw.find(prefix, pos)
        if pos < 0 or pos + len(prefix) + 4 > len(raw):
            return found
        va = text['address'] + pos
        to = va + len(prefix) + 4 + struct.unpack_from('<i', raw, pos + len(prefix))[0]
        if to == target:
            found.append(va)
        pos += 1


def dynamic_symbol(image, info):
    sym, = [s for s in image.sections if s['name'] == '.dynsym']
    strings, = [s for s in image.sections if s['name'] == '.dynstr']
    index = info >> 32
    require((index + 1) * 24 <= sym['size'], 'dynamic symbol index')
    off = sym['offset'] + index * 24
    name, flags, other, shndx, value, size = struct.unpack_from('<IBBHQQ', image.data, off)
    require(name < strings['size'], 'dynamic string index')
    start = strings['offset'] + name
    end = image.data.find(b'\0', start, strings['offset'] + strings['size'])
    require(end >= start, 'unterminated dynamic symbol')
    return {'name': image.data[start:end].decode('ascii'), 'symbol_index': index,
            'symbol_file_offset': hex(off), 'name_file_offset': hex(start),
            'info': flags, 'other': other, 'section_index': shndx,
            'value': hex(value), 'size': size}



def incoming(image, fdes):
    """Qualified .text encoded-form census; not arbitrary dynamic dispatch."""
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cache, result, bindings = {}, [], []
    for name in INCOMING:
        target = BODIES[name][0]
        slots = [s for s, (info, value, _) in image.relocs().items() if info == 8 and value == target]
        expected = INCOMING[name]
        require(slots == expected, 'incoming RELATIVE census: ' + name)
        bindings.append({'role': name, 'target': hex(target), 'slots': [hex(s) for s in slots]})
        forms = [(target, b'\xe8')] + [(s, pre) for s in slots for pre in (b'\xff\x15', b'\xff\x25')]
        for address, prefix in forms:
            for site in call_candidates(image, address, prefix):
                owners = [f for f in fdes if f['start'] <= site < f['end']]
                require(len(owners) == 1, 'incoming FDE ownership')
                f, = owners
                if f['start'] not in cache:
                    raw = image.get(f['start'], f['end'] - f['start'])
                    rows = list(decoder.disasm_lite(raw, f['start']))
                    require(sum(row[1] for row in rows) == len(raw), 'incoming complete decode')
                    cache[f['start']] = {row[0]: row for row in rows}
                row = cache[f['start']].get(site)
                require(row and row[1] == len(prefix) + 4 and row[2] in ('call', 'jmp'), 'incoming instruction boundary')
                result.append({'role': name, 'site': hex(site), 'target_or_slot': hex(address),
                               'instruction': row[2] + ' ' + row[3], 'bytes': image.get(site, row[1]).hex(), 'owner': f})
    return {'qualified_candidates': result, 'relative_bindings': bindings,
            'limits': 'Only E8 and RIP-relative FF15/FF25 forms in .text; no arbitrary register/vtable caller or runtime-reachability claim.'}


def observe(data, *, body_hashes=True, exports=True):
    image = Image(data)
    _, fdes = eh_frame_records(image.data, image.sections)
    relocs = image.relocs()
    bodies, boundaries, ends = [], set(), set()
    for name, (start, end, fde_va, digest) in BODIES.items():
        fs = [f for f in fdes if f['start'] == start]
        require(len(fs) == 1 and fs[0]['end'] == end and fs[0]['fde'] == fde_va,
                'FDE binding: ' + name)
        raw = image.get(start, end - start)
        if body_hashes:
            require(sha(raw) == digest, 'body digest: ' + name)
        row = {'role': name, 'start': hex(start), 'end': hex(end), 'bytes': len(raw),
               'sha256': sha(raw), 'file_offset': hex(image.off(start)), 'enclosing_fde': fs[0]}
        if exports:
            decoded = export_rows(image, name, start, end)
            starts = {a for a, _, _ in decoded}
            boundaries.update(starts)
            ends.update(a + len(b) for a, b, _ in decoded)
            row['instructions'], row['calls_and_tail_jumps'], row['returns'] = len(decoded), [], []
            row['scope'] = 'Spot iterator rollover after raw empty tag0: advance16-byte outer cursor before checked metadata indexing, build then replace the current inner iterator, and poll fallback only at outer exhaustion. Inner iterator and row converter semantics remain opaque.'
            for va, raw, asm in decoded:
                branch = re.match(r'j\w+\s+([0-9a-f]+)\s', asm)
                if branch:
                    require(int(branch[1], 16) in starts or asm.startswith('jmp'), 'conditional branch outside decoded FDE')
                if asm == 'ret':
                    row['returns'].append(hex(va))
                if not re.match(r'call\s', asm) and raw[:2] != b'\xff\x25':
                    continue
                call = {'site': hex(va), 'bytes': raw.hex(), 'disassembly': asm}
                if raw[:1] == b'\xe8':
                    to = va + 5 + struct.unpack_from('<i', raw, 1)[0]
                    call['direct_target'] = hex(to)
                    call['target_fde'] = next((f for f in fdes if f['start'] == to), None)
                elif raw[:2] in (b'\xff\x15', b'\xff\x25'):
                    slot = va + 6 + struct.unpack_from('<i', raw, 2)[0]
                    require(slot in relocs, 'unbound call slot')
                    info, target, off = relocs[slot]
                    call.update(slot=hex(slot), relocation_info=hex(info), addend=hex(target),
                                relocation_file_offset=hex(off))
                    if info & 0xffffffff != 8:
                        call['symbol'] = dynamic_symbol(image, info)
                else:
                    call['qualification'] = 'Register-indirect call; concrete target remains unresolved'
                row['calls_and_tail_jumps'].append(call)
        bodies.append(row)
    obligations = json.loads((PACKET / 'obligations.json').read_text())
    for name, r in obligations.items():
        start, end, raw = int(r['va'], 16), int(r['end'], 16), bytes.fromhex(r['bytes'])
        require(len(raw) == end - start and image.get(start, len(raw)) == raw,
                'instruction obligation: ' + name)
        if exports:
            require(start in boundaries and end in ends, 'instruction span boundary: ' + name)
    bindings = []
    for slot, target in SLOTS.items():
        require(relocs.get(slot, ())[:2] == (8, target), 'RELATIVE binding: ' + hex(slot))
        bindings.append({'slot': hex(slot), 'target': hex(target),
                         'relocation_file_offset': hex(relocs[slot][2])})
    imports = []
    for slot, (index, name) in IMPORTS.items():
        require(relocs.get(slot, ())[:2] == ((index << 32) | 6, 0), 'GLOB_DAT binding: ' + name)
        symbol = dynamic_symbol(image, relocs[slot][0])
        require(symbol['name'] == name and symbol['info'] == 18 and symbol['other'] == 0 and
                symbol['section_index'] == 0 and symbol['value'] == '0x0' and symbol['size'] == 0,
                'undefined dynamic function: ' + name)
        imports.append({'slot': hex(slot), 'relocation_info': hex(relocs[slot][0]), 'symbol': symbol})
    literals = []
    for name, (va, expected) in LITERALS.items():
        require(image.get(va, len(expected)) == expected, 'literal binding: ' + name)
        literals.append({'role': name, 'va': hex(va), 'file_offset': hex(image.off(va)),
                         'bytes': expected.hex(), 'length': len(expected)})
    if exports:
        frame, = [s for s in image.sections if s['name'] == '.eh_frame']
        headers = re.findall(r'^([0-9a-f]+) .*FDE cie=([0-9a-f]+) pc=([0-9a-f]+)\.\.([0-9a-f]+)$',
                             (PACKET / 'fdes.readelf.txt').read_text(), re.MULTILINE)
        actual = sorted(tuple(int(x, 16) for x in row) for row in headers)
        expected = sorted((r['enclosing_fde']['fde'] - frame['address'],
                           r['enclosing_fde']['cie'] - frame['address'],
                           int(r['start'], 16), int(r['end'], 16)) for r in bodies)
        require(actual == expected, 'independent readelf FDE headers')
    return {'schema': 1, 'target_sha256': sha(image.data), 'coordinates': 'ELF VA; exclusive ends',
            'bodies': bodies, 'measured_bytes': sum(r['bytes'] for r in bodies),
            'obligations': len(obligations), 'relative_bindings': bindings,
            'literals': literals, 'dynamic_imports': imports,
            'incoming': incoming(image, fdes) if exports else None,
            'captured_code_executed_or_emulated': False}


def build(data):
    require(len(data) == 105896032 and sha(data) == DIGEST, 'wrong node115 SHA-256 or size')
    require(type(data) is bytes, 'authenticated node115 input must be immutable bytes')
    return observe(data)


def controls(data):
    image, offsets = Image(data), []
    relocs = image.relocs()
    for name, r in json.loads((PACKET / 'obligations.json').read_text()).items():
        offsets.append((image.off(int(r['end'], 16) - 1), 'instruction ' + name))
    offsets += [(relocs[s][2] + 16, 'relative ' + hex(s)) for s in SLOTS]
    offsets += [(image.off(a), 'literal ' + name) for name, (a, _) in LITERALS.items()]
    offsets += [(image.off(b[2]) + 12, 'FDE range ' + name) for name, b in BODIES.items()]
    for slot, (index, name) in IMPORTS.items():
        symbol = dynamic_symbol(image, relocs[slot][0])
        offsets += [(relocs[slot][2] + 8, 'import relocation kind ' + name),
                    (relocs[slot][2] + 12, 'import symbol index ' + name),
                    (int(symbol['symbol_file_offset'], 16), 'import symbol name offset ' + name),
                    (int(symbol['name_file_offset'], 16), 'import symbol text ' + name)]
    result = []
    for off, label in offsets:
        changed = bytearray(data)
        changed[off] ^= 1
        try:
            observe(changed, body_hashes=False, exports=False)
        except ValueError as error:
            result.append({'control': label, 'file_offset': hex(off), 'rejection': str(error)})
        else:
            raise ValueError('corruption survived: ' + label)
    return {'whole_image_body_and_export_guards_bypassed': True, 'rejected': result, 'survived': []}


def encoded(value):
    return json.dumps(value, indent=2, sort_keys=True) + '\n'


EXPECTED_OBLIGATIONS_EXACT = {'build-before-replace': {'bytes': '488b83e0020000488b0048c7842490000000020000000f28442410410f1144246848898424700100004c89ac2478010000ba500100004889ef488d74243041ffd64889dfe8e4f5050048c70302000000ba500100004c89ff4889ee41ffd6', 'end': '0x22b3e71', 'va': '0x22b3e13'}, 'index-stride-and-converter-input': {'bytes': '488b7008488b41084c89e948c1e1050f1004080f29442410488b83d80200008b4810898c24900100000f10000f298424800100004c89e74889eae87dce1200', 'end': '0x22b3e13', 'va': '0x22b3dd4'}, 'outer-stop-advance-and-bound': {'bytes': '4883bbb0020000000f8403010000488b83b8020000483b83c80200000f84ef000000488d481048898bb80200004c8b28488b8bd0020000488b71104939f50f83f3000000', 'end': '0x22b3dd4', 'va': '0x22b3d90'}, 'poll-existing-inner-first': {'bytes': '488d7c2428e81d210600807c2428000f851b010000', 'end': '0x22b3d6e', 'va': '0x22b3d59'}, 'repeat-or-fallback': {'bytes': '488d7c24284889dee802200600807c2428000f8407ffffff488b442438488b4c2408488941100f104424280f1101eb144881c358010000488b7c24084889dee8cb1f0600', 'end': '0x22b3eb5', 'va': '0x22b3e71'}}

def obligations_exact_mismatch(value):
    return None if value == EXPECTED_OBLIGATIONS_EXACT else 'obligations.json'

EXPECTED_RELATIONS_EXACT = {'counterfactuals': [{'mutated': [['poll-current', 'advance', 'convert@0', 'drop-old', 'install-2', 'poll-current'], 8, 'current'], 'new_byte': 8, 'original': [['poll-current', 'advance', 'convert@0', 'drop-old', 'install-2', 'poll-current'], 16, 'current'], 'va': '0x22b3db5'}, {'mutated': [['poll-current', 'advance', 'convert@32', 'drop-old', 'install-2', 'poll-current'], 16, 'current'], 'new_byte': 135, 'original': [['poll-current', 'advance'], 16, 'index-panic'], 'va': '0x22b3dcf'}, {'mutated': [['poll-current', 'poll-fallback@336'], 0, 'fallback'], 'new_byte': 80, 'original': [['poll-current', 'poll-fallback@344'], 0, 'fallback'], 'va': '0x22b3ea4'}], 'limits': 'Valid aligned descriptors and normally returning opaque poll/converter/drop boundaries. Supplied result tags describe observations at calls; this is not an implementation of those helpers. The cursor advances even before a bounds failure. Unwind publication retained in the export, not simulated.', 'native_operands': {'empty': 0, 'fallback_offset': 344, 'index_branch': 131, 'metadata_shift': 5, 'outer_stride': 16, 'replace_tag': 2}, 'projection_cases': 480}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

EXPECTED_VALIDATION_EXACT = {'status': 'completed', 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'full_fdes': 1, 'measured_bytes': 447, 'instructions': 96, 'deep_controls_rejected': 14, 'deep_controls_survived': 0, 'relation_cases': 480, 'counterfactuals': 3, 'focused_tests': 4, 'focused_exit': 0, 'captured_code_executed_or_emulated': False, 'native_export_regeneration': {'branch': 56, 'repeat_exports': 2, 'byte_identical': True, 'hashes': {'fdes.readelf.txt': 'eb8b9b14dcda1aa386fa62040ed91b85e902e4bd4b3c46ee41189e66433f279e', 'iterator.gnu.txt': '1b0697f7abb186ad934d02cac7f1f59d84391c290cbd88a77d2941054d42a084', 'iterator.llvm.txt': 'c28bf6894e979798723764124eba32510e9a7b032ec0c111e524136335299e48'}}, 'environment': {'platform': 'macOS arm64', 'python': '3.14.7', 'capstone': '5.0.7', 'pytest': '9.0.2', 'GNU_binutils': '2.47.20260726', 'LLVM': '18.1.4', 'capture': 'Linux x86-64 ELF; statically parsed only'}, 'upstream_ci': {'commit': '05bc2de303c05525b71e7e257426e741bc66a390', 'url': 'https://github.com/lalalune/hyperliquid-source/actions/runs/41757547792', 'observed': '583 modules attempted, 0 failed; workflow failed subsequently at stale README catalogue count. No hosted result for these new branches is claimed.'}, 'common_input_identity': {'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'method': 'SHA-256 of every base-tracked regular file in each of five prepared worktrees, including materialized LFS inputs and generated inventory outputs. Submodule commit identities separately verified by make verify. New packet and test paths are excluded by construction.', 'regular_files_compared': 8635, 'bytes_per_worktree': 327120127, 'worktrees': 5, 'manifest_sha256': 'f675a716e3e4b9a2ec461654c53bb498007b034fed3889665b7369fd378aa219', 'mismatches': []}, 'environment_repairs': ['Hydrated research LFS pointers before required verification.', 'Installed pytest after the initial shared-suite inventory had three missing-pytest failures; those three modules reran successfully (47 tests).', 'The first focused-run wrapper used system Python without Capstone. It was corrected to use the verified venv interpreter; all focused runs then passed.'], 'catalogue_note': 'Base README/SVG displayed 559 work items although 560 README records are tracked. Each independent new packet makes the generated count 561. Counts describe inventory, not component completion.', 'unique_deep_control_offsets': 14, 'log_normalization': 'Retained text logs strip trailing horizontal whitespace only; original local output hashes are recorded where applicable.', 'completed_at': '2026-11-04T15:56:16.759084+00:00', 'common_suite': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T14:46:02.923513+00:00', 'finished_at': '2026-11-04T15:55:07.387343+00:00', 'elapsed_seconds': 4144.402208375046, 'exit_code': 2, 'modules_attempted': 584, 'modules_failed': 1, 'failed_module': 'test_verify_packets.py', 'failure_cause': 'The scope-check audit file was updated during the long suite without immediately regenerating MANIFEST.sha256. Final packaging freezes the evidence, regenerates hashes, and reruns all 12 manifest-module tests independently on every branch.', 'source_branch': 'feature/node115-spot-iterator-inner-rollover', 'shared_existing_modules': 583, 'additional_module': 'test_node115_spot_iterator_inner_rollover.py'}, 'initial_shared_suite': {'modules_attempted': 583, 'modules_failed': 3, 'failure': 'pytest was missing for the first three pytest-style modules; subsequently installed', 'repair_recheck': '47 tests passed in the three affected modules', 'qualification': 'This runner fixed its module inventory before new packet modules were added; generated inventory documentation was updated later during its run. Exact-base hosted CI independently passed all 583 modules.'}, 'logs': {'shared-full-suite.log': {'source_sha256': '73c64ebb1ac989481b624fc1a82b7105f1d723b91e19ac00ece8393ba727dfc5', 'retained_sha256': '73c64ebb1ac989481b624fc1a82b7105f1d723b91e19ac00ece8393ba727dfc5', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'initial-shared-suite.log': {'source_sha256': '03c388185fd44cf07553b46096469b66287fe4d033695f73397bf0061fd00c56', 'retained_sha256': '03c388185fd44cf07553b46096469b66287fe4d033695f73397bf0061fd00c56', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'pytest-recheck.log': {'source_sha256': '33627c59795ec9f8b83f1d12198a461eb9be2b3c8849079a8c5a4ed7691f955a', 'retained_sha256': '33627c59795ec9f8b83f1d12198a461eb9be2b3c8849079a8c5a4ed7691f955a', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'base-catalogue-reproduce.log': {'source_sha256': '67d598688501c0aef6eb57d7a258f3f7a22cc9001d254fee2ac66636b94bfdc3', 'retained_sha256': '67d598688501c0aef6eb57d7a258f3f7a22cc9001d254fee2ac66636b94bfdc3', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'focused.log': {'source_sha256': '90473349d646e5802df5ef39601cd981e0bc8da3e8181dee65f95c98d9e505d6', 'retained_sha256': '90473349d646e5802df5ef39601cd981e0bc8da3e8181dee65f95c98d9e505d6', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'final-integrity.log': {'source_sha256': '53b3395b6f9affa79610cac4ec3762cb7b857bb309d93f39f05ffdcf7960d1a5', 'retained_sha256': '53b3395b6f9affa79610cac4ec3762cb7b857bb309d93f39f05ffdcf7960d1a5', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}}, 'large_artifacts': {'pr-census.json': {'stored_as': 'pr-census.json.bz2', 'compression': 'bzip2 (Python standard library)', 'uncompressed_sha256': '44c24ac7c499c9f2a1fc68549976da80d9bb4607c54d5d88ba18f7c7c7aaf232', 'stored_sha256': '80e8cfd70a50cdb4cc82ef1013b72da4601854e4b14aef85b81d928ea74c9881'}, 'common-inputs.sha256': {'stored_as': 'common-inputs.sha256.bz2', 'compression': 'bzip2 (Python standard library)', 'uncompressed_sha256': 'f675a716e3e4b9a2ec461654c53bb498007b034fed3889665b7369fd378aa219', 'stored_sha256': '83cc7aba4e0ff6156425fc87195177fb39313d4cbc4f4f1557e6061612072af8'}, 'shared-full-suite.log': {'stored_as': 'shared-full-suite.log.bz2', 'compression': 'bzip2 (Python standard library)', 'uncompressed_sha256': '73c64ebb1ac989481b624fc1a82b7105f1d723b91e19ac00ece8393ba727dfc5', 'stored_sha256': '0584d5d7ff724c7b8138feebf08b2442421509ac82357e491492fa95a9ccd38d'}, 'initial-shared-suite.log': {'stored_as': 'initial-shared-suite.log.bz2', 'compression': 'bzip2 (Python standard library)', 'uncompressed_sha256': '03c388185fd44cf07553b46096469b66287fe4d033695f73397bf0061fd00c56', 'stored_sha256': 'ac20ef54943a2206702869013ccbb5361db45fa4db2f378ae4befebb4efdb6ed'}}, 'final_independent_integrity': {'command': ['make', 'doctor', 'verify', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T15:56:25.923717+00:00', 'finished_at': '2026-11-04T15:57:00.269769+00:00', 'exit_code': 0, 'manifest_recheck_command': ['/private/tmp/hl-review1303-venv/bin/python', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_verify_packets.py', '-v'], 'manifest_recheck_tests': 12, 'manifest_recheck_exit': 0}}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_SCOPE_CHECK_EXACT = {'checked_at': '2026-11-04T15:53:02.671840+00:00', 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'terms': ['22b3d40'], 'scope': 'Spot iterator rollover after raw empty tag0: advance16-byte outer cursor before checked metadata indexing, build then replace the current inner iterator, and poll fallback only at outer exhaustion. Inner iterator and row converter semantics remain opaque.', 'pr_count': 2851, 'open': 209, 'merged': 2307, 'pr_file_records': 48273, 'omitted_patch_records': 6050, 'exact_address_matches': [], 'related_prs': [2629, 2538], 'history': {'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'paths': ['research', 'tools', 'tests', 'docs', 'src'], 'method': 'All unique reachable Git blob versions under selected contribution/evidence paths, via rev-list --objects and cat-file; lowercase exact address/literal substring search. Imported artifacts and reference trees excluded. Complements all-state PR patch audit.', 'blob_count': 35548, 'bytes': 942536782, 'hits': []}, 'limits': ['GitHub omits some file patches. Merged history and 211 unique omitted unmerged source/evidence blobs were additionally searched. Compressed fixtures and imported/reference trees were not interpreted.', 'PR #1151 reaches the API 3000-file ceiling; its merged content is in the reachable-history audit.', 'Exact address absence alone is not a semantic uniqueness proof; related PR scopes were inspected manually.', 'Compressed binary fixtures and imported/reference trees are not interpreted as source.', 'This snapshot does not reserve work against subsequent submissions.'], 'omitted_patch_followup': {'file_records': 256, 'unique_blobs': 211, 'hits': [], 'report_sha256': 'b532e73c1ac8d1ef8d1601eed9308ea32fbc618ad788125f0947e9d53ab77513', 'scope': 'Unmerged all-state PR files omitted by patch API in research/tools/tests/docs/src, excluding compressed and image formats'}, 'decimal_address_terms': ['36388160'], 'decimal_pr_matches': [], 'decimal_history': {'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'paths': ['research', 'tools', 'tests', 'docs', 'src'], 'method': 'All unique reachable Git blob versions under selected contribution/evidence paths, via rev-list --objects and cat-file; lowercase exact address/literal substring search. Imported artifacts and reference trees excluded. Complements all-state PR patch audit.', 'blob_count': 35548, 'bytes': 942536782, 'hits': []}, 'final_new_pr_scope_review': {'2851': 'Allocator lu opt groups 56-60 leaves; unrelated functions and component.', '2852': 'Gossip dispatcher beginning 0x5a5dbc0 and client-block bounds; 17 FDEs, distinct from all five selected FDEs. Its 22 file records and omitted payload were checked.', '2853': 'Allocator lu opt groups 61-64 leaves; unrelated functions and component.', '2854': 'Priority-bid wrapper 0x285d2e0, handler 0x2c32660, reservation/state helper 0x28b5120 and associated functions; separate consumer and effect ordering. All 40 file records, including the omitted records.json blob, checked.'}, 'final_address_audit': {'checked_at': '2026-11-04T15:53:02.671840+00:00', 'pr_count': 2851, 'hits': [], 'hex_and_decimal_addresses': [36388160, 94834752, 94818224, 43308848, 94816496], 'latest_changed_prs': [2854], 'latest_changed_pr_hits': []}}

def scope_check_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_CHECK_EXACT else 'scope-check.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if obligations_exact_mismatch(__import__('json').loads((_packet / 'obligations.json').read_text())):
        raise SystemExit('obligations.json exact mismatch')
    if relations_exact_mismatch(__import__('json').loads((_packet / 'relations.json').read_text())):
        raise SystemExit('relations.json exact mismatch')
    if validation_exact_mismatch(__import__('json').loads((_packet / 'validation.json').read_text())):
        raise SystemExit('validation.json exact mismatch')
    if scope_check_exact_mismatch(__import__('json').loads((_packet / 'scope-check.json').read_text())):
        raise SystemExit('scope-check.json exact mismatch')

def main():
    _exact_packet_check()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    data = TARGET.read_bytes()
    result = build(data)
    outputs = {'records.json': result}
    if args.controls:
        outputs['controls.json'] = controls(data)
    for name, value in outputs.items():
        text = encoded(value)
        if args.write:
            (PACKET / name).write_text(text)
        else:
            require((PACKET / name).read_text() == text, 'regeneration mismatch: ' + name)
    print(f"PASS: {len(result['bodies'])} complete FDEs / {result['measured_bytes']} bytes")
    if args.controls:
        print(f"PASS: {len(outputs['controls.json']['rejected'])} deep corruption controls")


if __name__ == '__main__':
    main()

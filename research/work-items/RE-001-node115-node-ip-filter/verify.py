#!/usr/bin/env python3
"""Authenticate node115 node-ip-filter; static reads only, no capture execution."""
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
BODIES = {'filter': (95596880, 95597659, 20684628, '247751c0f90f35006e880eb6c51cbdfe4a7c13a06e8459e0c9545cf7505acd7f'), 'collector': (95927392, 95929310, 20711832, '41cc56671533c18b6cf8087f67075677ba1348d8e09f983d0b39d0f29e45c99d'), 'predicate': (83620464, 83622411, 20004528, '8cda1d92a7a1d4e69a67676be065a944cda0c8a0e68d89348ea68d399a7da925'), 'tracing_wrapper': (83018864, 83021221, 19971040, '9969968630c579e0dc77393dae2f9b0649e3192c54df4dc09235dc78c583daa1'), 'rebuild': (81525376, 81525670, 19890836, '0bb514a0aa3aa32818a8acbb7d823ca076803a3d96e91a79653b16d181a6bcac')}
SLOTS = {105630368: 4436347, 105630392: 4436347, 105777944: 22065936, 105772192: 104193584, 105772224: 23596203, 105804808: 95596880, 105630416: 4436347, 105772160: 104159280, 105772184: 21095012, 105779160: 96148064, 105581592: 4408811, 105820824: 81095168, 105823144: 93726912, 105779240: 22421792, 105803864: 74915696, 105777432: 105842368, 105779176: 96149776, 104927816: 4514591, 105773552: 97025360, 105841088: 22449632, 104850040: 4514591, 105511000: 4426086, 105777576: 97112512, 105776400: 97127712, 105777808: 22428944, 105777816: 23630880, 105772216: 97106176, 105775256: 21801712, 105511096: 4475475, 105779344: 23595936, 105511144: 4475475, 105779936: 23595888, 105511120: 4475475, 105511168: 4475475, 105820864: 83095552}
SUPPORT = {}
LITERALS = {'source_0x43b17b': (4436347, b'node/src/consensus/node_ips.rs'), 'location_0x64bcaa0': (105630376, b'\x1e\x00\x00\x00\x00\x00\x00\x00O\x00\x00\x00\x1e\x00\x00\x00'), 'location_0x64bcab8': (105630400, b'\x1e\x00\x00\x00\x00\x00\x00\x00M\x00\x00\x00\r\x00\x00\x00'), 'location_0x64bcad0': (105630424, b'\x1e\x00\x00\x00\x00\x00\x00\x00:\x00\x00\x004\x00\x00\x00'), 'source_0x4345eb': (4408811, b'base/src/file_mod_time_tracker.rs'), 'location_0x64b0c18': (105581600, b'!\x00\x00\x00\x00\x00\x00\x00>\x00\x00\x00\r\x00\x00\x00'), 'source_0x44e31f': (4514591, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs'), 'location_0x6411248': (104927824, b'L\x00\x00\x00\x00\x00\x00\x00\xdb\x00\x00\x00\x14\x00\x00\x00'), 'location_0x63fe278': (104850048, b'L\x00\x00\x00\x00\x00\x00\x00\xdb\x00\x00\x00\x14\x00\x00\x00'), 'source_0x438966': (4426086, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/thread/local.rs'), 'location_0x649f858': (105511008, b'O\x00\x00\x00\x00\x00\x00\x00\xdf\x01\x00\x00\x19\x00\x00\x00'), 'source_0x444a53': (4475475, b'base/src/lock_id.rs'), 'location_0x649f8b8': (105511104, b'\x13\x00\x00\x00\x00\x00\x00\x00I\x00\x00\x00+\x00\x00\x00'), 'location_0x649f8e8': (105511152, b'\x13\x00\x00\x00\x00\x00\x00\x00b\x00\x00\x00\x1b\x00\x00\x00'), 'location_0x649f8d0': (105511128, b'\x13\x00\x00\x00\x00\x00\x00\x00l\x00\x00\x00+\x00\x00\x00'), 'location_0x649f900': (105511176, b'\x13\x00\x00\x00\x00\x00\x00\x00s\x00\x00\x00J\x00\x00\x00'), 'filter_operation': (9694291, b'firewall_filtered_check_is_blocked')}
IMPORTS = {105772296: (7, 'memcpy')}
INCOMING = {'filter': [105804808], 'collector': [], 'predicate': [], 'tracing_wrapper': [], 'rebuild': []}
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
            row['scope'] = 'Raw query-result substitution, side-vector recording, keep/drop polarity and report gating; IP classification internals, tracing/timing semantics and generic map reconstruction remain outside the claim.'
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


EXPECTED_RELATIONS_JSON_EXACT = {'counterfactuals': [{'mode': 0, 'mutated_record_keep': [False, False], 'new_byte': 3, 'operand': 'special query result', 'original_record_keep': [True, True], 'query': 2, 'va': '0x4fbf450'}, {'mode': 3, 'mutated_record_keep': [True, True], 'new_byte': 2, 'operand': 'mode selector', 'original_record_keep': [True, False], 'query': 2, 'va': '0x5b2b16f'}, {'mode': 0, 'mutated_record_keep': [False, False], 'new_byte': 132, 'operand': 'collector polarity', 'original_record_keep': [False, True], 'query': 0, 'va': '0x5b7bde5'}], 'limits': 'The query routine remains opaque; raw 0/1/2 meanings are not assigned. All 256 byte values are a local projection domain, not proof of reachable query outputs. Timing, tracing, locks, sorting, deduplication, allocation and IP-policy semantics are not reconstructed. No target execution or emulation.', 'native_operands': {'collector_branches': ['0f85', '0f84', '741d'], 'mode_value': 3, 'report_flag_branch': '0f84', 'special_result': [2, 2]}, 'order': ['collect with side-vector recording', 'rebuild collection', 'store 32-byte rebuilt header', 'optional report', 'copy 104-byte state to output'], 'partition': {'plain_drop': 65024, 'plain_keep': 256, 'record_drop': 1, 'record_keep': 255}, 'query_mode_cases': 65536, 'report_cases': 131072, 'report_counterfactual': {'count': 1, 'flag': 0, 'mode': 3, 'new_byte': 133, 'va': '0x5b2b252'}, 'report_true_cases': 255, 'rows': [{'kept': 'all modes', 'query_low_byte': 0, 'record': False}, {'kept': 'mode != 3', 'query_low_byte': 2, 'record': True}, {'kept': False, 'query_low_byte': 'all other byte values', 'record': False}]}

def relations_json_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_JSON_EXACT else 'relations.json'

EXPECTED_VALIDATION_JSON_EXACT = {'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'platform': 'macOS arm64; static analysis of Linux x86-64 ELF', 'tools': {'python': ['Python 3.14.7'], 'capstone': ['5.0.7'], 'gnu': ['GNU objdump (GNU Binutils) 2.47.20260726', 'Copyright (C) 2026 Free Software Foundation, Inc.'], 'llvm': ['Homebrew LLVM version 18.1.4', '  Optimized build.']}, 'baseline': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 76, 'reported_cases': 382, 'skips': 3, 'provenance': 'Reused the completed baseline from the exact unchanged base commit and same tools/environment retained in contribution #2200. Fresh make doctor verify also passed before this research in /private/tmp/hl-contribution17. No new full baseline run claimed.', 'log': 'baseline.log.gz'}, 'documented_skips': ['Pinned official libcore archive not supplied (HL_RE014_LIBCORE).', 'Nonce-ring test requires explicit Rust compiler and Capstone 5.0.6; host static checker uses Capstone 5.0.7.', 'Native JDK does not have a separate nested JRE.'], 'agent_metadata': {'provider': 'OpenAI', 'model': 'gpt-6-astra', 'client': 'codex-desktop', 'client_version': '26.1027.61615', 'client_version_source': 'CFBundleShortVersionString of the current desktop host application'}, 'contribution_checks': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 77, 'reported_cases': 386, 'skips': 3, 'log': 'validation.log.gz', 'log_redactions': 'Local home and analysis-venv paths replaced with placeholders; results unchanged.'}, 'captured_code_executed_or_emulated': False, 'hosted_ci': 'not observed', 'container_validation': 'not performed', 'progress_gates': 'unchanged', 'packet_checks': {'bodies': 5, 'bytes': 7295, 'instructions': 1474, 'deep_corruption_rejections': 81, 'relations': 'relations.json'}, 'final_metadata_check': 'Full suite ran before recording its own result and refreshed audit. Packet manifests, doctor, verify, catalogue-check and reproduce were checked again after this metadata update; follow-up output retained outside the packet to avoid self-hashing.'}

def validation_json_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_JSON_EXACT else 'validation.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if relations_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'relations.json'))):
        raise AssertionError('relations.json exact mismatch')
    if validation_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'validation.json'))):
        raise AssertionError('validation.json exact mismatch')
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

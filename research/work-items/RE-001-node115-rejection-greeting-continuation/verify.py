#!/usr/bin/env python3
"""Authenticate node115 rejection-greeting-continuation; static reads only, no capture execution."""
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
BODIES = {'sender': (94782944, 94784146, 20618544, 'f38b0ad50c114fdfb01558c7469c08e30d15df63ec38574965c98f0f488cec69')}
SLOTS = {105772192: 104193584, 105611448: 94681296, 105804296: 94945552, 105775608: 96164304, 105611496: 4396009, 105772704: 23596080, 105779000: 96163408, 105612944: 4480438, 105780064: 23600768, 105780072: 23600736, 105623896: 4489627, 105772224: 23596203}
SUPPORT = {}
LITERALS = {'source_0x4313e9': (4396009, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/string.rs'), 'location_0x64b80e8': (105611504, b'K\x00\x00\x00\x00\x00\x00\x00d\x0b\x00\x00\x0e\x00\x00\x00'), 'source_0x445db6': (4480438, b'node/src/connections.rs'), 'location_0x64b8690': (105612952, b'\x17\x00\x00\x00\x00\x00\x00\x00;\x02\x00\x00\x12\x00\x00\x00'), 'source_0x44819b': (4489627, b'net_utils/src/tcp/write.rs'), 'location_0x64bb158': (105623904, b'\x1a\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00\x11\x00\x00\x00'), 'outer_states': (9672056, b'\x90\xb0\x12\x05\x97\xb3\x12\x05\x8a\xb3\x12\x05\xe5\xb0\x12\x05'), 'nested_states': (9672072, b'\xfa\xb0\x12\x05\xa3\xb3\x12\x05\x94\xb3\x12\x05j\xb1\x12\x05'), 'literal_context_0x93acba': (9678010, b'connection_limit_checks errorcould not send rejection greetingreplica_cmdsgossip'), 'literal_context_0x93acd7': (9678039, b'could not send rejection greetingreplica_cmdsgossip_server_connect_to_peercandid'), 'literal_context_0x93a961': (9677153, b'a Display implementation returned an error unexpectedlyasync_loadpHotfixArgsNode')}
IMPORTS = {}
INCOMING = {'sender': []}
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
            row['scope'] = 'Rejection greeting construction, pending retention and terminal reporting/cleanup order. Send helper, timing units, admission policy, lock correctness and network delivery remain opaque.'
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


EXPECTED_VALIDATION_EXACT = {'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'platform': 'macOS arm64; static analysis of Linux x86-64 ELF', 'tools': {'python': ['Python 3.14.7'], 'capstone': ['5.0.7'], 'gnu': ['GNU objdump (GNU Binutils) 2.47.20260726', 'Copyright (C) 2026 Free Software Foundation, Inc.'], 'llvm': ['Homebrew LLVM version 18.1.4', '  Optimized build.']}, 'baseline': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 76, 'reported_cases': 382, 'skips': 3, 'provenance': 'Reused completed full baseline from the identical unchanged main and same environment, retained in prior #2523. Fresh make doctor verify passed for this batch before edits. No new full baseline run claimed.', 'log': 'baseline.log.gz'}, 'documented_skips': ['Pinned official libcore archive not supplied (HL_RE014_LIBCORE).', 'Nonce-ring test requires explicit Rust compiler and Capstone 5.0.6; host static checker uses Capstone 5.0.7.', 'Native JDK does not have a separate nested JRE.'], 'agent_metadata': {'provider': 'OpenAI', 'model': 'gpt-6-astra', 'client': 'codex-desktop', 'client_version': '26.1027.61615', 'client_version_source': 'CFBundleShortVersionString of the current desktop host application'}, 'contribution_checks': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 77, 'reported_cases': 386, 'skips': 3, 'log': 'validation.log.gz', 'log_redactions': 'Local home and analysis-venv paths only.'}, 'packet_checks': {'bodies': 1, 'bytes': 1202, 'instructions': 260, 'deep_corruption_rejections': 30}, 'captured_code_executed_or_emulated': False, 'hosted_ci': 'not observed', 'container_validation': 'not performed', 'progress_gates': 'unchanged', 'final_metadata_check': {'command': 'make doctor verify catalogue-check reproduce', 'recording': 'Run again after recording the suite result and audit; output is retained outside the self-hashed packet and reported in the PR.'}}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_SCOPE_CHECK_EXACT = {'checked_at': '2026-11-03T21:31:32.380026+00:00', 'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'pull_requests': 2557, 'highest_number': 2562, 'open': 536, 'merged': 1774, 'changed_file_records': 43326, 'without_patch': 5710, 'method': 'All-state paginated pulls plus title/body/changed-path/patch search. Cache reused only with unchanged head AND base. Semantic near-matches read and distinguished; final live recheck recorded before submission.', 'prior_work': [1755, 1912], 'conclusion': 'No overlapping semantic claim found within stated audit limits.', 'limits': ['Unpublished or undeclared work cannot be ruled out.', 'Some file records omit patches; #1151 hits GitHub 3000-file limit.', 'Address/text matching is not an exhaustive semantic-equivalence proof.'], 'closed_unmerged': 247, 'search_pattern': '0x5a645e0|connection_limit_checks error|could not send rejection greeting', 'matching_pull_requests': [], 'main_address_literal_matches': [], 'historical_evidence_blob_audit': 'history-audit.json', 'closest_semantic_boundary': 'See the explicit prior-work distinctions in README.md. Address-only novelty was insufficient: candidate order-removal, exchange-hash-publication, EMA, singleton, restart-token and firewall questions were discarded because earlier PRs covered their semantics.'}

def scope_check_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_CHECK_EXACT else 'scope-check.json'

EXPECTED_HISTORY_AUDIT_EXACT = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'paths': ['research', 'tools', 'tests', 'docs', 'src'], 'method': 'All unique reachable Git blob versions under selected contribution/evidence paths, via rev-list --objects and cat-file; lowercase exact address/literal substring search. Imported artifacts and reference trees excluded. Complements all-state PR patch audit.', 'blob_count': 27456, 'bytes': 648843620, 'hits': [{'blob': '6dc9c6b637054bb6b6421cf1869e2b3d0a0dffb3', 'path': 'research/imported/can1357-literal-classes.json', 'matches': ['liner_flush_period']}, {'blob': '813da85e2e5f2289b2b6278c9d0a4c2db331b755', 'path': 'research/imported/visor.strings.txt', 'matches': ['liner_flush_period']}, {'blob': '602a33d9591b1cc70d7cb7951c8f67b982223e46', 'path': 'research/work-items/RE-014-action-dispatch-drift/action-dispatch-drift.json', 'matches': ['0x54ccef0']}]}

def history_audit_exact_mismatch(value):
    return None if value == EXPECTED_HISTORY_AUDIT_EXACT else 'history-audit.json'

EXPECTED_RELATIONS_EXACT = {'counterfactuals': [{'mutated': {'state': 1, 'trace': ['nested cleanup', 'release encoded buffer', 'owner cleanup', 'secondary cleanup', 'release reference']}, 'new_byte': 2, 'original': {'state': 3, 'trace': ['retain pending send']}, 'va': '0x5a64707'}, {'mutated': {'state': 1, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'report rejection failure', 'unlock', 'drop error', 'owner cleanup', 'secondary cleanup', 'release reference']}, 'new_byte': 133, 'original': {'state': 1, 'trace': ['nested cleanup', 'release encoded buffer', 'owner cleanup', 'secondary cleanup', 'release reference']}, 'va': '0x5a6479b'}, {'mutated': {'state': None, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'fatal format']}, 'new_byte': 132, 'original': {'state': 1, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'report rejection failure', 'unlock', 'drop error', 'owner cleanup', 'secondary cleanup', 'release reference']}, 'va': '0x5a6480b'}], 'examples': [{'error': 0, 'format_error': 0, 'state': 1, 'status': 0, 'trace': ['nested cleanup', 'release encoded buffer', 'owner cleanup', 'secondary cleanup', 'release reference']}, {'error': 0, 'format_error': 1, 'state': 1, 'status': 0, 'trace': ['nested cleanup', 'release encoded buffer', 'owner cleanup', 'secondary cleanup', 'release reference']}, {'error': 1, 'format_error': 0, 'state': 1, 'status': 0, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'report rejection failure', 'unlock', 'drop error', 'owner cleanup', 'secondary cleanup', 'release reference']}, {'error': 1, 'format_error': 1, 'state': None, 'status': 0, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'fatal format']}, {'error': 4096, 'format_error': 0, 'state': 1, 'status': 0, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'report rejection failure', 'unlock', 'drop error', 'owner cleanup', 'secondary cleanup', 'release reference']}, {'error': 4096, 'format_error': 1, 'state': None, 'status': 0, 'trace': ['nested cleanup', 'release encoded buffer', 'lock', 'format error', 'fatal format']}, {'error': 0, 'format_error': 0, 'state': 3, 'status': 1, 'trace': ['retain pending send']}, {'error': 0, 'format_error': 1, 'state': 3, 'status': 1, 'trace': ['retain pending send']}, {'error': 1, 'format_error': 0, 'state': 3, 'status': 1, 'trace': ['retain pending send']}, {'error': 1, 'format_error': 1, 'state': 3, 'status': 1, 'trace': ['retain pending send']}, {'error': 4096, 'format_error': 0, 'state': 3, 'status': 1, 'trace': ['retain pending send']}, {'error': 4096, 'format_error': 1, 'state': 3, 'status': 1, 'trace': ['retain pending send']}], 'limits': 'Valid status0/1, initial/resumed state and well-formed owned inputs. Normal returning cleanup/lock/report helpers. No network send, admission policy, clock units or complete exception-safety proof.', 'native_operands': {'complete_state': 1, 'error_skip_opcode': 132, 'format_error_opcode': 133, 'nested_parameter_bits': 4633641066610819072, 'pending_state': 3, 'pending_tag': 1}, 'projection_cases': 3072}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch(__import__('json').loads((_packet / 'validation.json').read_text())):
        raise SystemExit('validation.json exact mismatch')
    if scope_check_exact_mismatch(__import__('json').loads((_packet / 'scope-check.json').read_text())):
        raise SystemExit('scope-check.json exact mismatch')
    if history_audit_exact_mismatch(__import__('json').loads((_packet / 'history-audit.json').read_text())):
        raise SystemExit('history-audit.json exact mismatch')
    if relations_exact_mismatch(__import__('json').loads((_packet / 'relations.json').read_text())):
        raise SystemExit('relations.json exact mismatch')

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

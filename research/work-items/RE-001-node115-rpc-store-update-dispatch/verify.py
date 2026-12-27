#!/usr/bin/env python3
"""Authenticate node115 rpc-store-update-dispatch; static reads only, no capture execution."""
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
BODIES = {'constructor': (83555680, 83556800, 20001356, 'dbacfcdce6b190972cfb88e163e434b64a97330d2c9fd3f95481ad876af4438c'), 'worker': (83556800, 83558337, 20001432, 'e0c73e45e86e47a1d33f46de67c61aa0ebacf3c6a55f20904cdcabfd3d05621e')}
SLOTS = {105511480: 4402830, 105772160: 104159280, 105511504: 4402830, 105511528: 83056480, 105772176: 21094993, 104862848: 4400833, 105773552: 97025360, 105772224: 23596203, 105804376: 94955520, 105804296: 94945552, 105804936: 83555680, 105511560: 4402830, 105780064: 23600768, 105780072: 23600736, 105512744: 4414052, 105512032: 4413143, 105777552: 23238288, 105775112: 22335040, 105511584: 4402830, 105511608: 4402830, 105511408: 4402830, 105511384: 4402830, 105804384: 94954272, 105841088: 22449632, 104850040: 4514591, 105775608: 96164304, 105779000: 96163408, 105511552: 83556800}
SUPPORT = {}
LITERALS = {'source_0x432e8e': (4402830, b'node/src/consensus/rpc.rs'), 'location_0x649fa38': (105511488, b'\x19\x00\x00\x00\x00\x00\x00\x00e\x00\x00\x00%\x00\x00\x00'), 'location_0x649fa50': (105511512, b'\x19\x00\x00\x00\x00\x00\x00\x00f\x00\x00\x002\x00\x00\x00'), 'source_0x4326c1': (4400833, b'base/src/lu.rs'), 'location_0x6401480': (104862856, b'\x0e\x00\x00\x00\x00\x00\x00\x00\xd7\x00\x00\x00$\x00\x00\x00'), 'location_0x649fa88': (105511568, b'\x19\x00\x00\x00\x00\x00\x00\x00l\x00\x00\x00<\x00\x00\x00'), 'source_0x435a64': (4414052, b'net_utils/src/channel.rs'), 'location_0x649ff28': (105512752, b'\x18\x00\x00\x00\x00\x00\x00\x00a\x00\x00\x00/\x00\x00\x00'), 'source_0x4356d7': (4413143, b'/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/mpsc/unbounded.rs'), 'location_0x649fc60': (105512040, b'F\x00\x00\x00\x00\x00\x00\x00\xa7\x00\x00\x00/\x00\x00\x00'), 'location_0x649faa0': (105511592, b'\x19\x00\x00\x00\x00\x00\x00\x00p\x00\x00\x00G\x00\x00\x00'), 'location_0x649fab8': (105511616, b'\x19\x00\x00\x00\x00\x00\x00\x00q\x00\x00\x00a\x00\x00\x00'), 'location_0x649f9f0': (105511416, b'\x19\x00\x00\x00\x00\x00\x00\x00\xaf\x00\x00\x00$\x00\x00\x00'), 'location_0x649f9d8': (105511392, b'\x19\x00\x00\x00\x00\x00\x00\x00\xac\x00\x00\x00\x16\x00\x00\x00'), 'source_0x44e31f': (4514591, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs'), 'location_0x63fe278': (104850048, b'L\x00\x00\x00\x00\x00\x00\x00\xdb\x00\x00\x00\x14\x00\x00\x00'), 'worker_descriptor_size_alignment': (105511536, b'\x88\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00'), 'state_table_outer': (9540252, b'\x02ki\x04\x9egi\x04\x91gi\x04Rgi\x04'), 'state_table_middle': (9540268, b'Zgi\x04\xaagi\x04\x9bgi\x04cgi\x04'), 'state_table_inner': (9540284, b'kgi\x04\xb8gi\x04\xa9gi\x04\xecgi\x04'), 'literal_context_0x91998a': (9542026, b'rpc updateconsensus rpc storetx_hash_to_txblock_hash_to_signed_blockRpc store si'), 'literal_context_0x919994': (9542036, b'consensus rpc storetx_hash_to_txblock_hash_to_signed_blockRpc store size statsin'), 'literal_context_0x9199ce': (9542094, b'Rpc store size statsinvalid bool value, must be 0 or 1LockIdinnerdeadlock_detect'), 'literal_context_0x9199a7': (9542055, b'tx_hash_to_txblock_hash_to_signed_blockRpc store size statsinvalid bool value, m'), 'literal_context_0x9199b4': (9542068, b'block_hash_to_signed_blockRpc store size statsinvalid bool value, must be 0 or 1')}
IMPORTS = {105772296: (7, 'memcpy')}
INCOMING = {'constructor': [105804936], 'worker': [105511552]}
# Image/export helpers adapted from MIT-authored packets #2111, #2141, #2154 and #2184/#2200.
# All target spans, constants and semantic deductions below are newly measured.
def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        # Corruption controls edit a bytearray. Parse one immutable image
        # so the section table and all later reads see the same mutation.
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
    data = image.data
    _, fdes = eh_frame_records(data, image.sections)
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
            row['scope'] = 'RPC worker capture, poll-tag routing, stats-before-insertion order and two selected store targets. Cache helper internals, eviction policy, channel scheduling and logging delivery remain outside the claim.'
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
    return {'schema': 1, 'target_sha256': sha(data), 'coordinates': 'ELF VA; exclusive ends',
            'bodies': bodies, 'measured_bytes': sum(r['bytes'] for r in bodies),
            'obligations': len(obligations), 'relative_bindings': bindings,
            'literals': literals, 'dynamic_imports': imports,
            'incoming': incoming(image, fdes) if exports else None,
            'captured_code_executed_or_emulated': False}


def build(data):
    require(len(data) == 105896032 and sha(data) == DIGEST, 'wrong node115 SHA-256 or size')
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


EXPECTED_HISTORY_AUDIT_JSON_EXACT = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'paths': ['research', 'tools', 'tests', 'docs', 'src'], 'method': 'All unique reachable Git blob versions under selected contribution/evidence paths, via rev-list --objects and cat-file; lowercase exact address/literal substring search. Imported artifacts and reference trees excluded. Complements all-state PR patch audit.', 'blob_count': 27456, 'bytes': 648843620, 'hits': [{'blob': '6dc9c6b637054bb6b6421cf1869e2b3d0a0dffb3', 'path': 'research/imported/can1357-literal-classes.json', 'matches': ['liner_flush_period']}, {'blob': '813da85e2e5f2289b2b6278c9d0a4c2db331b755', 'path': 'research/imported/visor.strings.txt', 'matches': ['liner_flush_period']}, {'blob': '602a33d9591b1cc70d7cb7951c8f67b982223e46', 'path': 'research/work-items/RE-014-action-dispatch-drift/action-dispatch-drift.json', 'matches': ['0x54ccef0']}]}

def history_audit_json_exact_mismatch(value):
    return None if value == EXPECTED_HISTORY_AUDIT_JSON_EXACT else 'history-audit.json'

EXPECTED_SCOPE_CHECK_JSON_EXACT = {'checked_at': '2026-11-03T21:31:32.380026+00:00', 'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'pull_requests': 2557, 'highest_number': 2562, 'open': 536, 'merged': 1774, 'changed_file_records': 43326, 'without_patch': 5710, 'method': 'All-state paginated pulls plus title/body/changed-path/patch search. Cache reused only with unchanged head AND base. Semantic near-matches read and distinguished; final live recheck recorded before submission.', 'prior_work': [1032, 2523], 'conclusion': 'No overlapping semantic claim found within stated audit limits.', 'limits': ['Unpublished or undeclared work cannot be ruled out.', 'Some file records omit patches; #1151 hits GitHub 3000-file limit.', 'Address/text matching is not an exhaustive semantic-equivalence proof.'], 'closed_unmerged': 247, 'search_pattern': '0x4faf560|0x4faf9c0|Rpc store size stats|tx_hash_to_tx|block_hash_to_signed_block|rpc update', 'matching_pull_requests': [], 'main_address_literal_matches': [], 'historical_evidence_blob_audit': 'history-audit.json', 'closest_semantic_boundary': 'See the explicit prior-work distinctions in README.md. Address-only novelty was insufficient: candidate order-removal, exchange-hash-publication, EMA, singleton, restart-token and firewall questions were discarded because earlier PRs covered their semantics.'}

def scope_check_json_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_CHECK_JSON_EXACT else 'scope-check.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if history_audit_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'history-audit.json'))):
        raise AssertionError('history-audit.json exact mismatch')
    if scope_check_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'scope-check.json'))):
        raise AssertionError('scope-check.json exact mismatch')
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

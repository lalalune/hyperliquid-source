#!/usr/bin/env python3
"""Authenticate node115 time-lock filename collection; static reads only, no capture execution."""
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
BODIES = {'collector': (93723184, 93724210, 20517600, '42ff587f2c29bff9899971686f1ecdab721a59337ba680453d771dc19d0ec8e3'), 'caller': (94805600, 94807605, 20618800, 'b31826b262a180ba0717d1e16249fb14a7b12163a7afbe29285d6779e2c1231d'), 'directory': (94805008, 94805591, 20618716, 'c421c1650f4183da8747d98d7f33957a6ff102b6b26c9aaab6aa6e07446872e9')}
SLOTS = {105777464: 97170784, 105774248: 23598560, 105772192: 104193584, 105605120: 4439753, 105777944: 22065936, 105777432: 105842368, 105772776: 21095328, 105613552: 4439753, 105777616: 22028752, 105779720: 22422496, 105774120: 21327952, 105613504: 4439753, 105613256: 4439753, 105777624: 22029088, 105613528: 4439753, 105824192: 95072400, 105772160: 104159280, 105781072: 22897600, 105772176: 21094993, 105611320: 4514591, 105773552: 97025360, 105772224: 23596203, 105777448: 22022752, 105777472: 97055936, 105613184: 4439753}
SUPPORT = {}
LITERALS = {'source_path': (4439753, b'node/src/visor_time_lock.rs'), 'json_suffix': (9678483, b'.json'), 'empty_error': (9678488, b'no local time lock files'), 'directory_false': (9678231, b'visor_time_lock'), 'directory_true': (9678246, b'publisher_visor_time_lock'), 'path_format': (4519445, b'\xc0\x12/hyperliquid_data/\xc0\x00'), 'bad_file_format': (4497302, b'\x12skipping bad file \xc0\x02: \xc0\x00'), 'source_location_0x64b6800': (105605128, b'\x1b\x00\x00\x00\x00\x00\x00\x00\xe9\x00\x00\x00$\x00\x00\x00'), 'source_location_0x64b8780': (105613192, b'\x1b\x00\x00\x00\x00\x00\x00\x00\x92\x00\x00\x00\t\x00\x00\x00'), 'source_location_0x64b88f0': (105613560, b'\x1b\x00\x00\x00\x00\x00\x00\x00.\x00\x00\x005\x00\x00\x00'), 'source_location_0x64b88c0': (105613512, b'\x1b\x00\x00\x00\x00\x00\x00\x00I\x00\x00\x00\t\x00\x00\x00'), 'source_location_0x64b87c8': (105613264, b'\x1b\x00\x00\x00\x00\x00\x00\x00\xd7\x00\x00\x00\x08\x00\x00\x00'), 'source_location_0x64b88d8': (105613536, b'\x1b\x00\x00\x00\x00\x00\x00\x00N\x00\x00\x00\t\x00\x00\x00')}
IMPORTS = {105773560: (11, 'bcmp')}
INCOMING = {'collector': [], 'caller': [105804832], 'directory': []}
# Image/export helpers adapted from the MIT-authored capacity-summary packet (#2000).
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
    for name, (target, *_) in BODIES.items():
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
            row['scope'] = 'primary collector semantics' if name == 'collector' else 'context only: selected caller/name-builder relations; full function semantics not claimed'
            for va, raw, asm in decoded:
                branch = re.match(r'j\w+\s+([0-9a-f]+)\s', asm)
                if branch:
                    require(int(branch[1], 16) in starts, 'local branch outside decoded FDE')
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
                    call['qualification'] = ('RBX holds release slot 0x64df4a0 on this path' if va == 0x5961dc8 else 'Register-indirect payload destructor; concrete target remains unresolved')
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


EXPECTED_OVERLAP_JSON_EXACT = {'checked_at_utc': '2026-11-02T19:22:09.139060+00:00', 'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'all_state_prs': 2106, 'highest_pr_number': 2107, 'states': {'open': 81, 'closed': 247, 'merged': 1778}, 'metadata_search': 'titles and bodies for every all-state PR', 'metadata_hits': [], 'file_patch_snapshots': 2106, 'file_records': 37586, 'file_records_without_patch': 5573, 'api_file_limit_prs': [1151], 'pattern': '5961a30|93723184|5a69c10|94805008|5a69e60|94805600|93ad97|93ada6|visor_time_lock|no local time lock files|time.lock.{0,30}(file|collect)|numeric.{0,25}(filename|file.name)', 'patch_hits': [{'number': 1151, 'hits': [{'path': 'research/work-items/RE-014-release-drift/node-94-115-paths.json', 'matches': ['+    "path": "node/visor_time_lock.rs",'], 'total_matching_lines': 1}]}, {'number': 1123, 'hits': [{'path': 'research/work-items/RE-014-release-drift/node-94-115-paths.json', 'matches': ['+    "path": "node/visor_time_lock.rs",'], 'total_matching_lines': 1}]}, {'number': 37, 'hits': [{'path': 'research/work-items/RE-014-release-drift/node-94-115-paths.json', 'matches': ['+    "path": "node/visor_time_lock.rs",'], 'total_matching_lines': 1}]}, {'number': 9, 'hits': [{'path': 'research/work-items/RE-014-release-drift/node-94-115-paths.json', 'matches': ['+    "path": "node/visor_time_lock.rs",'], 'total_matching_lines': 1}]}], 'current_main_result': 'Only source-path inventory observations; no selected function recovery in research/tools/tests/src.', 'main_history_commits': 5242, 'history_search': "git log origin/main --format='%H %s' -G '5961a30|5a69c10|5a69e60|93ad97|93ada6|no local time lock files' -- research tools tests src", 'history_matches': [{'commit': '385ce8484947f7caac50b50bc85b31a2c5e33c29', 'disposition': 'Unrelated node94 address 0x393ad97 contains shorter candidate literal-address string 93ad97.'}, {'commit': '3f03355e502a862a4f4bb1022b092d8ce4ce06e0', 'disposition': 'Unrelated node94 fixture hex byte string contains 93ad97.'}, {'commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'disposition': 'Migration removes those historical files; not selected node115 body recovery.'}], 'non_pr_issues': 0, 'related_work': [{'prs': [9, 37, 1123, 1151], 'distinction': 'Path inventories only; no selected body, grammar, compaction or last-value proof.'}, {'prs': [2050], 'distinction': 'Public dependency census; generic helper implementations are excluded from this packet. Maintainer comment reviewed; no competing claim of these first-party-path relations.'}, {'prs': [928], 'distinction': 'Different cache-suffix selector and callers; shared generic formatting/path conventions are not new library claims.'}, {'prs': [2000], 'distinction': 'Only MIT image/export plumbing reused. Different release and bodies; no transferred node94 semantics.'}], 'decision': 'No overlapping recovery of the selected node115 bodies or bounded relation found.', 'limits': ['GitHub omits patches for some files; PR1151 file listing reaches its 3000-file cap. Current main and all main-reachable history were also searched for selected addresses/literals.', 'Unchanged-head patch snapshots are reused from the initial audit or earlier work; they are not a claim that GitHub base-dependent diffs are immutable.', 'Text/encoded-address searches cannot identify every semantically equivalent unnamed change, unavailable external branch, undeclared or future work.', 'History search emitted a rename-detection-limit warning on the migration; additions/deletions were still searched and matching payloads inspected.'], 'snapshot_sha256': 'c7ab212b3e9b59620d9dbcf51f39e7d2d046d91af91cbc71a71021fde3e9d162'}

def overlap_json_exact_mismatch(value):
    return None if value == EXPECTED_OVERLAP_JSON_EXACT else 'overlap.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if overlap_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'overlap.json'))):
        raise AssertionError('overlap.json exact mismatch')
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

"""Static proof for identical peer experiments; no additional coverage credit."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CENSUS = ROOT / 'research/work-items/RE-002-node115-rust-vendor-wave6-census'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
from elf_index import sections
from fde_extents import fde_extents
from peer_comparisons import owned_bodies, repeats_body, same_source


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Proof:
    def __init__(self, registry):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if not (digest(self.data) == SHA):
            raise AssertionError('target identity')
        self.text = next(s for s in sections(self.data) if s['name'] == '.text')
        _, fdes, _ = fde_extents(self.data)
        self.fdes = {(f['start'], f['end']) for f in fdes if f['section'] == '.text'}
        self.owned = owned_bodies(ROOT, 'node115-rust-vendor-w6-', registry)
        self.records = {(r['start'], r['end']): r for r in json.loads((CENSUS / 'census.json').read_text())['records']}
        self.bodies = (CENSUS / 'bodies.bin').read_bytes()
        self.accepted = []

    def repeated(self, document, row, bodies):
        if not isinstance(document, dict) or document.get('target_sha256') != SHA:
            return False
        if any(k in row for k in ('id', 'source_length', 'comparison', 'start_va', 'end_va', 'vaddr', 'size', 'size_bytes')):
            return False
        start, end = row.get('start'), row.get('end')
        if type(start) is not int or type(end) is not int:
            return False
        if 'bytes' in row and row['bytes'] != end - start:
            return False
        key = start, end
        original, owner = self.records.get(key), self.owned.get(key)
        if not original or not owner or key not in self.fdes:
            return False
        n, offset = end - start, row.get('source_offset')
        if type(offset) is not int or offset < 0:
            return False
        source = bodies[offset:offset + n]
        old = self.bodies[original['source_offset']:original['source_offset'] + n]
        off = self.text['offset'] + start - self.text['address']
        target = self.data[off:off + n]
        if (len(source) != n or source != old
                or digest(source) != row.get('source_body_sha256')
                or digest(source) != original['source_body_sha256']
                or not same_source(owner, digest(source))
                or digest(target) != original['target_body_sha256']
                or digest(target) != owner['target_body_sha256']
                or [(f.get('offset'), f.get('kind'), f.get('width', 4), f.get('addend')) for f in (row.get('relocations') or [])] != [(f['offset'], f['kind'], f.get('width', 4), f['addend']) for f in original['relocations']]):
            return False
        return bp.compare(source, target, row['relocations'])['relocation_qualified']


def collect_peer_intervals(mod, registry):
    proof = Proof(registry)
    intervals = []
    for pattern in ('*/records.json', '*/census.json'):
        for path in sorted((ROOT / 'research/work-items').glob(pattern)):
            if path.parent == CENSUS:
                continue
            try:
                document = json.loads(path.read_text())
            except (ValueError, OSError):
                continue
            rows = document if isinstance(document, list) else document.get('windows', document.get('records', document.get('matches', [])))
            if not isinstance(rows, list):
                continue
            bodies = None
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if repeats_body(proof.owned, document, row):
                    continue
                start = mod._parse_int(row.get('start_va', row.get('start', row.get('vaddr'))))
                size = mod._parse_int(row.get('size', row.get('size_bytes', row.get('bytes'))))
                if start is None:
                    continue
                if size is None:
                    end = mod._parse_int(row.get('end_va', row.get('end')))
                    if end is not None:
                        size = end - start
                if size is None or size <= 0:
                    continue
                # Only exact wave-6 extents can be duplicate experiments.
                if (start, start + size) in proof.records:
                    body_path = path.parent / 'bodies.bin'
                    if bodies is None:
                        bodies = body_path.read_bytes() if body_path.is_file() else b''
                    if proof.repeated(document, row, bodies):
                        proof.accepted.append((path.relative_to(ROOT).as_posix(), row, document, bodies))
                        continue
                intervals.append((start, start + size))
    return intervals, proof


def controls(proof):
    count = 0
    for path, row, document, bodies in proof.accepted:
        for field, value in [('start', row['start'] + 1), ('end', row['end'] - 1),
                             ('source_body_sha256', '0' * 64), ('source_offset', -1),
                             ('relocations', []), ('id', 'new-owner')]:
            changed = copy.deepcopy(row)
            changed[field] = value
            if not (not proof.repeated(document, changed, bodies)):
                raise AssertionError(field)
            count += 1
        changed = dict(document, target_sha256='0' * 64)
        if not (not proof.repeated(changed, row, bodies)):
            raise AssertionError()
        bad = bytearray(bodies)
        bad[row['source_offset']] ^= 1
        if not (not proof.repeated(document, row, bytes(bad))):
            raise AssertionError()
        key = row['start'], row['end']
        owner = proof.owned.pop(key)
        if not (not proof.repeated(document, row, bodies)):
            raise AssertionError()
        proof.owned[key] = dict(owner, target_body_sha256='0' * 64)
        if not (not proof.repeated(document, row, bodies)):
            raise AssertionError()
        proof.owned[key] = owner
        data = proof.data
        off = proof.text['offset'] + row['start'] - proof.text['address']
        damaged = bytearray(data)
        damaged[off] ^= 1
        proof.data = bytes(damaged)
        if not (not proof.repeated(document, row, bodies)):
            raise AssertionError()
        proof.data = data
        count += 5
    return count


def main():
    spec = importlib.util.spec_from_file_location('wave6', CENSUS / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    registry = bp.load_registry(ROOT)
    intervals, proof = collect_peer_intervals(mod, registry)
    other = [(w['start'], w['end']) for w in registry['windows']
             if w['target'] == 'node115' and not w['id'].startswith(mod.WINDOW_PREFIX)]
    merged, starts = mod._build_merged(other + intervals)
    for rec in proof.records.values():
        if not (not mod._overlaps(merged, starts, rec['start'], rec['end'])):
            raise AssertionError()
    # A new competing registry claim remains an overlap even with identical bytes.
    for _, row, _, _ in proof.accepted:
        merged_bad, starts_bad = mod._build_merged(other + intervals + [(row['start'], row['end'])])
        if not (mod._overlaps(merged_bad, starts_bad, row['start'], row['end'])):
            raise AssertionError()
    print(json.dumps({'target_sha256': SHA, 'duplicates': [
        {'path': p, 'start': hex(r['start']), 'end': hex(r['end']), 'source_body_sha256': r['source_body_sha256']}
        for p, r, _, _ in proof.accepted], 'mutation_controls_rejected': controls(proof),
        'registry_overlap_controls': len(proof.accepted), 'wave6_windows_checked': len(proof.records)}, indent=2))


if __name__ == '__main__':
    main()

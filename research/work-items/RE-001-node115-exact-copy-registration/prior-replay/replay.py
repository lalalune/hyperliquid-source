"""RE-001 #11355. Check superseded compiler bodies on the captured #115 image."""
from collections import Counter
import csv
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, loads_evidence, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def digest(body):
    return hashlib.sha256(body).hexdigest()


def replay():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(image) == SHA, 'wrong node image')
    text, = [s for s in sections(image) if s['name'] == '.text']
    extents = Counter((f['start'], f['end']) for f in eh_frame_records(image)[1])
    registry = loads_evidence((ROOT / 'research/byte-windows.json').read_bytes())
    pins = registry['evidence_sha256']

    @lru_cache(maxsize=4)
    def load(name):
        raw = (ROOT / name).read_bytes()
        require(digest(raw) == pins[name], 'source or relocation file drift ' + name)
        return raw

    @lru_cache(maxsize=1)
    def shard(name):
        require(name in registry['shards'], 'missing shard ' + name)
        return loads_evidence((ROOT / name).read_bytes())['windows']

    with (HERE / 'extents.tsv').open() as f:
        expected = list(csv.DictReader(f, delimiter='\t'))
    require(len(expected) == len({r['va'] for r in expected}) == 83, 'incomplete replay inventory')
    total = equal = raw = fields = mutations = truncated = 0
    print('Linux x86-64 node #115 SHA-256', SHA, flush=True)
    for row in expected:
        start = int(row['va'], 16)
        end = start + int(row['size'])
        require(text['address'] <= start < end <= text['address'] + text['size'], 'outside .text')
        require(extents[start, end] == 1, 'extent differs from .eh_frame')
        pos = start - text['address'] + text['offset']
        captured = image[pos:pos + end - start]
        owner, = [w for w in shard(row['shard']) if w['start'] == start and w['target'] == 'node115']
        prior = owner['prior_candidate']
        for w in (owner, prior):
            require((w['target'], w['start'], w['end'], w['target_body_sha256']) ==
                    ('node115', start, end, digest(captured)), 'changed target extent ' + row['va'])
        source = prior['source']
        data = load(source['path'])
        require(source['encoding'] in ('hex', 'binary'), 'unexpected source encoding')
        if source['encoding'] == 'hex':
            data = bytes.fromhex(data.decode('ascii'))
        offset = source.get('offset', 0)
        require(type(offset) is int and 0 <= offset <= len(data) - len(captured), 'bad source offset')
        code = data[offset:offset + len(captured)]
        require(source.get('length', len(code)) == len(code), 'bad source length')
        require(digest(code) == source['body_sha256'] == row['source_sha256'], 'changed compiler body')
        rels = prior['relocations']
        if isinstance(rels, dict):
            value = loads_evidence(load(rels['path']))
            for key in rels['pointer']:
                value = value[key]
            rels = value
        require(digest(json.dumps(rels, sort_keys=True, separators=(',', ':')).encode()) ==
                row['fields_sha256'], 'changed relocation list ' + row['va'])
        actual = compare(code, captured, rels)
        require(actual['relocation_qualified'], 'non-relocation mismatch ' + row['va'])
        masked = {i for r in rels for i in range(r['offset'], r['offset'] + r.get('width', 4))}
        literal = sorted(set(range(len(code))) - masked)
        for i in {literal[0], literal[len(literal) // 2], literal[-1]}:
            bad = bytearray(code)
            bad[i] ^= 1
            require(not compare(bytes(bad), captured, rels)['relocation_qualified'], 'accepted mutation')
            mutations += 1
        try:
            compare(code[:-1], captured, rels)
        except ValueError:
            truncated += 1
        else:
            raise ValueError('accepted truncation')
        total += len(captured)
        raw += actual['raw_equal_bytes']
        equal += actual['equal_non_relocation_bytes']
        fields += len(rels)
        print(row['va'], row['size'], prior['id'], actual['raw_equal_bytes'],
              actual['equal_non_relocation_bytes'], len(rels), digest(captured), flush=True)
    print('FDEs', len(expected), 'bytes', total, 'equal raw', raw, 'equal outside fields', equal, flush=True)
    print('relocations', fields, 'rejected byte changes', mutations, 'rejected truncations', truncated, flush=True)


if __name__ == '__main__':
    replay()

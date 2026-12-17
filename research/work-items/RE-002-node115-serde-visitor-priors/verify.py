"""Check every archived candidate against its registered #115 interval."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def verify():
    node = ROOT / 'artifacts/node/115/hl-node'
    with node.open('rb') as source:
        assert hashlib.file_digest(source, 'sha256').hexdigest() == NODE
    registry = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
    path = str((HERE / 'previous.json').relative_to(ROOT))
    data = (ROOT / path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == registry['evidence_sha256'][path]
    prior = json.loads(data)
    seen = set()
    for row in registry['windows']:
        ref = row.get('prior_candidate', {})
        if ref.get('path') != path:
            continue
        index, = ref['pointer']
        assert type(index) is int and 0 <= index < len(prior) and index not in seen
        seen.add(index)
        old = prior[index]
        assert old['target'] == 'node115'
        for key in ('id', 'target', 'start', 'end', 'target_body_sha256'):
            assert row[key] == old[key], (index, key)
        assert old['relocations'] and row['relocations'] is None
        assert row['source']['body_sha256'] == old['target_body_sha256']
    assert len(seen) == len(prior) == 21052
    print('node', NODE)
    print('previous.json', digest)
    print(len(seen), 'unique pointers, identical target IDs, extents and digests')


if __name__ == '__main__':
    verify()

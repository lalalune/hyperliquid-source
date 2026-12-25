"""Use unplaced compiler sections. Load linked comparisons only after prediction."""
from hashlib import sha256
import json
from pathlib import Path

from unwind_compare_115 import require

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = 'research/work-items'
HERE = Path(__file__).resolve().parent
ROOTS = (0x176feb0, 0x2b182b0, 0x3151e90, 0x3350c00, 0x4670ae0, 0x5b20f70, 0x5b244d0, 0x5b4c8f0)
VEC, VISITOR, UINT, FIXED, WRITE, LOG, OPT, DROP = ROOTS


def sha(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, indent=1, sort_keys=True)+'\n').encode()


def frame(image, a):
    f = image.frame(a)
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in f.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}


def reference(root, entry):
    value = json.loads((root/entry['path']).read_bytes())
    for k in entry['pointer']:
        value = value[k]
    return value


def compiler(root):
    source = json.loads((HERE/'inputs.json').read_bytes())
    out = {}
    for key, row in source.items():
        doc = row['source']
        raw = (root/doc['path']).read_bytes()[doc['offset']:doc['offset']+doc['length']]
        require(sha(raw) == doc['body_sha256'], 'compiler body')
        fields = []
        used = set()
        for f in reference(root, row['fields']):
            k, kind, add = f['offset'], f.get('kind', f.get('type')), f['addend']
            require(kind in (2, 4, 9) and add in (-4, 896) and f.get('width', 4) == 4
                    and raw[k:k+4] == bytes(4) and not used.intersection(range(k, k+4)),
                    'unmodified compiler section')
            used.update(range(k, k+4))
            fields.append([k, kind, add])
        out[int(key, 16)] = dict(raw=raw.hex(), fields=fields, sha256=sha(raw))
    require(tuple(out) == ROOTS, 'scoped roots')
    return out

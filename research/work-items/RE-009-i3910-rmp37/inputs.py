"""Read only pre-link compiler sections for the first-party archive and L4 readers."""
from hashlib import sha256
import json

from unwind_compare_115 import require

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = 'research/work-items'
OBJECTS = 'RE-009-i3910-archive-decoders/objects.json'
FRAMES = 'RE-009-i3910-decode-full/children.json'
ROOTS = {
    0x17b82e0: ('evm', '12EvmBlockWire', 725),
    0x196d300: ('evm', '12SystemTxWire', 1902),
    0x18c9bc0: ('evm', '19ReadPrecompileInput', 2073),
    0x1a3cfa0: ('evm', '11ReceiptWire', 1902),
    0x2cf1300: ('misc', '14invalid_length', 82),
}
ENUM, SYSTEM, MAP, RECEIPT, LENGTH = ROOTS


def sha(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, indent=1, sort_keys=True)+'\n').encode()


def frame(image, a):
    f = image.frame(a)
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in f.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}


def compiler(root):
    data = json.loads((root/ITEMS/OBJECTS).read_bytes())
    out = {}
    for a, (key, token, n) in ROOTS.items():
        (name, row), = [(name, item) for name, item in data[key]['sections'].items()
                        if token in name and len(item.get('raw', '')) == n*2]
        raw = bytes.fromhex(row['raw'])
        used = set()
        for k, kind, add in row['refs']:
            require(kind in (2, 4, 9) and add in (-4, 896) and raw[k:k+4] == bytes(4)
                    and not used.intersection(range(k, k+4)), 'unmodified compiler section')
            used.update(range(k, k+4))
        out[a] = dict(symbol=name, raw=row['raw'], fields=row['refs'], sha256=sha(raw))
    out[ENUM]['object_frame'] = json.loads((root/ITEMS/FRAMES).read_bytes())[hex(ENUM)]['object_frame']
    return out

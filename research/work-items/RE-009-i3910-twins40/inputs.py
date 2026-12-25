"""Use unplaced compiler sections. Load linked comparisons only after prediction."""
from hashlib import sha256
import json
from pathlib import Path

from unwind_compare_115 import require

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = 'research/work-items'
HERE = Path(__file__).resolve().parent

STATIC, HASH, ARCHIVE = 0x44e5d50, 0x5adfc70, 0x5b222f0
GROUP_A = (0x38ec5b0, 0x38ec870, 0x38ecfe0)
GROUP_B = (0x51b3580, 0x51b5bf0)
REFS = (0x4ecdc60, 0x4ecdc90)
DROPS = (0x4ecdd70, 0x4ece150)
EXPECTED = 0x5c3edf0
ROOTS = (STATIC, HASH, ARCHIVE, *GROUP_A, *REFS, *DROPS, *GROUP_B, EXPECTED)


def sha(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, indent=1, sort_keys=True)+'\n').encode()


def frame(image, a):
    f = image.frame(a)
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in f.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}


def compiler(root):
    import ast
    inputs = root/ITEMS
    def pick(packet, fn, k, blob='bodies.bin', source='source'):
        packet = inputs/packet
        obj = json.loads((packet/(fn+'.json')).read_bytes())
        row = (obj if type(obj) is list else obj.get('windows', obj.get('records')))[k]
        raw = (packet/blob).read_bytes()
        if blob.endswith('.hex'):
            raw = bytes.fromhex(raw.decode())
        if fn == 'objects':
            off, size, digest = row['offset'], row['size'], row['sha256']
            fields = [[j, 2, add] for j, kind, add, *_ in row['relocations'] if kind == 'pc32']
            require('static_clone' in row['name'] and len(fields) == 1, 'static clone')
        else:
            off, size = row[source+'_offset'], row.get('size') or row['end']-row['start']
            digest = row['body_sha256' if source == 'body' else source+'_body_sha256']
            if source == 'unlinked':
                data = ast.parse((packet/'verify.py').read_bytes())
                specs, = [ast.literal_eval(x.value) for x in data.body if isinstance(x, ast.Assign)
                          and any(getattr(t, 'id', '') == 'SLOT_SPECS' for t in x.targets)]
                require(row['slot_key'] == 'drop_s153', 'drop slot')
                fields = [list(rel[:3]) for rel in specs['drop_s153']['relocs']]
            else:
                fields = [[q['offset'], q.get('kind', q.get('type')), q['addend']]
                          for q in row['relocations']]
        body = raw[off:off+size]
        require(sha(body) == digest and all(body[j:j+4] == bytes(4) and kind in (2, 4, 9, 41)
                and add == -4 for j, kind, add in fields), 'genuine unlinked section')
        return dict(raw=body.hex(), fields=fields, sha256=digest,
                    source=packet.name+'/'+blob, offset=off, record=k)
    method = 'RE-001-node115-foundation-modified-time'
    ref = pick(method, 'records', 16, 'rebuilt.hex')
    drop = pick(method, 'records', 19, 'rebuilt.hex')
    tcp = pick('RE-012-node115-tcp-stream-polls', 'records', 23, 'rebuilt.hex')
    shared = pick('RE-012-i3927-node-runtime-first-party-logic-wave9', 'records', 11,
                  source='unlinked')
    other = pick('RE-012-i3927-node-runtime-first-party-logic-wave10', 'records', 8,
                 source='unlinked')
    require(shared['raw'] == other['raw'] and shared['fields'] == other['fields']
            and ref['raw'] == tcp['raw'] and ref['fields'] == tcp['fields'], 'independent replicas')
    values = {STATIC: pick('RE-002-i3929-p01-http-builder-header-string', 'objects', 28, 'objects.bin'),
              HASH: pick('RE-011-evm-envelope-hash-22da790', 'census', 0),
              ARCHIVE: pick('RE-011-evm-archive-row-drop-230e6e0', 'census', 0),
              REFS[0]: ref, REFS[1]: tcp,
              EXPECTED: pick('RE-001-node115-first-party-debug-wave1-census', 'windows', 705,
                             source='body')}
    values.update(dict.fromkeys(DROPS, drop))
    values.update(dict.fromkeys(GROUP_A+GROUP_B, shared))
    return {a: values[a] for a in ROOTS}

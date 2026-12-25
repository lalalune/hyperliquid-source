"""Recover unplaced compiler sections, with no registration or linked bytes."""
from hashlib import sha256
import json
from pathlib import Path

from unwind_compare_115 import require

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = 'research/work-items'
HERE = Path(__file__).resolve().parent
HEADER, MAP, INTO, SERIAL, CONCAT = 0x1426dc0, 0x21def40, 0x2823920, 0x4199e30, 0x44e5db0
CONTAINS, MIME, DEBUG = 0x1531e30, 0x159fca0, 0x241ec10
SOME, BUF, TUPLE = 0x270b640, 0x27151c0, 0x2722750
PRINT, FLUSH, DISPLAY = 0x5c9b830, 0x5caa040, 0x5c3ed40
ROOTS = (HEADER, MAP, INTO, SERIAL, CONCAT, CONTAINS, MIME, DEBUG,
         SOME, BUF, TUPLE, PRINT, FLUSH, DISPLAY)


def sha(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, indent=1, sort_keys=True)+'\n').encode()


def frame(image, a):
    f = image.frame(a)
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in f.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}


def compiler(root):
    out = {}
    def pick(packet, subjects):
        p = root/ITEMS/('RE-002-node115-'+packet)
        one = packet == 'str-contains-ranged'
        blob = p/('body.bin' if one else 'bodies.bin')
        raw = blob.read_bytes()
        doc = json.loads((p/('records.json' if one else 'census.json')).read_bytes())
        for a, j in subjects.items():
            rec = doc['functions'][j] if one else doc['records'][j]
            off = 0 if one else rec['source_offset']
            n = rec['size'] if one else (rec['end']-rec['start'])
            code = raw[off:off+n]
            if not one:
                require(rec['start'] == a and sha(code) == rec['source_body_sha256'], 'source hash')
            fields = [[f['offset'], f['kind'], f['addend']] for f in rec['relocations']]
            require(len(code) == n and all(code[k:k+4] == bytes(4) and kind in (2,4,9,41)
                    for k,kind,add in fields), 'compiler placeholders')
            out[a] = dict(raw=code.hex(), fields=fields, sha256=sha(code),
                          source=p.name+'/'+blob.name, offset=off, record=j, symbol=rec.get('symbol'))
    pick('thinlto-wave3-census', {HEADER:0, SERIAL:291})
    pick('thinlto-wave4-census', {MAP:323, INTO:476, CONCAT:845, MIME:104, DEBUG:368})
    pick('str-contains-ranged', {CONTAINS:'0x1531e30'})
    pick('harness-rematch-01', {SOME:255, BUF:257, TUPLE:258})
    pick('std-census', {PRINT:289, FLUSH:305})
    details = json.loads((HERE/'probe.json').read_bytes())
    probes = {tag:data for chunk in details.values() for tag,data in chunk['records'].items()}
    for a, tag in ((PRINT,'print'),(FLUSH,'guard'),(CONTAINS,'contains'),(DISPLAY,'display')):
        q = probes[tag]
        fields = [rec[:3] for rec in q['fields']]
        if a == DISPLAY:
            out[a] = dict(raw=q['raw'], fields=fields, sha256=q['sha256'], source='probe.json',
                          offset=0, record=tag, symbol=q['names'][0])
        require(out[a]['raw']==q['raw'] and fields==out[a]['fields'] and
                sha(bytes.fromhex(q['raw']))==q['sha256'], 'independent compiler comparison')

    return {a:out[a] for a in ROOTS}

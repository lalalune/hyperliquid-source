"""Unlinked Rust sections from the RE-011 census, no target operands."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from unwind_compare_115 import require

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = Path('research/work-items')
CENSUS = BASE / 'RE-011-alt-evm-decoders'
PACKET = BASE / 'RE-009-i3910-alt39'
ROOTS = {0x1b772a0: (2055, 'FixedVisitor<20: usize>'), 0x22a59a0: (265, 'OptionVisitor<alt_evm_primitives::Address>'),
         0x31a0a10: (2137, 'BytesVisitor'), 0x2d23580: (133, 'visit_u8'), 0x5b1ccc0: (637, 'drop_in_place')}
FIX, OPTIONAL, BLOB, VISIT, DROP = ROOTS


def sha(data):
    return sha256(data).hexdigest()


def canon(v):
    return (json.dumps(v, sort_keys=True, indent=1)+'\n').encode()


def compiler(root):
    packet = root/CENSUS
    buf, metadata = (packet/'bodies.bin').read_bytes(), (packet/'census.json').read_bytes()
    require(sha(buf) == 'eab99a76234c5425233dac0a8e12a3caa27324a1306046fa4692115855c5af2f' and
            sha(metadata) == 'eae37b553d72c31ec5ed32c5191f984ca9ac1b0cf7a259342d2c10b835497029', 'census input')
    rows = json.loads(metadata)
    require(rows['target_sha256'] == NODE, 'census identity')
    out = {}
    for a, (size, token) in ROOTS.items():
        r, = [x for x in rows['windows'] if x['start'] == a]
        n = r['offset']
        data = buf[n:n+size]
        require(token in r['symbol'] and sha(data) == r['body_sha256'] and size == len(data),
                'pre-link compiler section')
        fields, taken = [], set()
        for field in r['relocations']:
            k, kind, add = field['offset'], field['type'], field['addend']
            require(kind in (2,4,9) and add in (-4,896) and data[k:k+4] == bytes(4)
                    and not taken.intersection(range(k,k+4)), 'compiler relocation')
            taken.update(range(k,k+4))
            fields.append((k, kind, add))
        out[a] = dict(symbol=r['symbol'], fields=fields, raw=data, offset=n)
    return out


def objects(where, compiled):
    data = (where/'objects.json').read_bytes()
    require(sha(data) == 'a12345704d0beb5b79a4bab0f7b4ec082a109b5c8b36052af7d73a9a6257d5be',
            'stored Rust objects')
    by_build = json.loads(data)
    typed = {}
    for a, label in [(FIX,'fixed'),(OPTIONAL,'option'),(BLOB,'bytes'),(VISIT,'visit')]:
        graph = by_build['stored' if a == BLOB else 'archive']
        row = graph['roots'][label]
        fields = [(k,h,v) for k,h,v,_ in row['relocations']]
        require(bytes.fromhex(row['raw']) == compiled[a]['raw'] and fields == compiled[a]['fields'],
                'typed and census compiler disagreement')
        symbols = {k:s for k,h,v,s in row['relocations']}
        typed[a] = dict(row=row, fields=symbols,
                        children={k:graph['sections'].get(s) for k,s in symbols.items()})
    return typed


def system(where):
    data = (where/'system.json').read_bytes()
    require(sha(data)=='a044da2221e3f175c1035356248a7e059e63595d728c50bd816b8a329f3256bb',
            'SystemTxWire compiler extract')
    return json.loads(data)

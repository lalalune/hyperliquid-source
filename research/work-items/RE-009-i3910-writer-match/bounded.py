"""Reproduce the writer comparison with the unresolved Entry calls left at zero."""
from hashlib import sha256
import json
from pathlib import Path

D = Path(__file__).resolve().parent


def derive():
    prediction = json.loads((D / 'prediction.json').read_bytes())
    data, rows = bytearray(), []
    for r in prediction['stores']:
        start = int(r['start'], 16)
        src = bytearray.fromhex(r['body_hex'])
        if sha256(src).hexdigest() != r['placed_sha256'] or len(src) != r['length']:
            raise ValueError('prediction digest or extent')
        pending, = [f for f in r['fields'] if f['model_order_only']]
        pos = pending['offset']
        if (pending['role'] != 'entry' or pending['kind'] != 4 or pending['addend'] != -4
                or src[pos:pos + 4].hex() != pending['value_hex']):
            raise ValueError('conditional operand')
        src[pos:pos + 4] = bytes(4)
        rel = dict(offset=pos, type=pending['kind'], symbol=pending['symbol'], addend=-4)
        rows.append(dict(start=start, end=start + len(src), source_offset=len(data),
                         source_body_sha256=sha256(src).hexdigest(), relocations=[rel]))
        data.extend(src)
    if len(rows) != 2 or len(data) != 3807:
        raise ValueError('expected both writers')
    return data, dict(target_sha256=prediction['target_sha256'], records=rows)


if __name__ == '__main__':
    data, doc = derive()
    if data != (D / 'bounded.bin').read_bytes() or doc != json.loads((D / 'bounded.json').read_bytes()):
        raise ValueError('bounded comparison changed')
    print('Two complete writer bodies, two Entry fields withheld', sha256(data).hexdigest())

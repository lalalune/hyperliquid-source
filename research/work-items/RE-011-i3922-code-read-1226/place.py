"""Writes the operands of the rebuilt function from the bound destinations. Static; nothing is executed.

place.py [--write]   every field gets destination + addend - place, or slot + addend - place for a GOT field. No byte of the node is copied:
the node is read afterwards, and the result must equal it.
"""
import json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def place(shift=0):
    models = json.loads((HERE / 'records.json').read_text())['models']
    if len(models) != 1:
        raise ValueError('place.py places exactly one model')
    model = models[0]
    body = bytearray((HERE / 'bodies.bin').read_bytes())
    offsets = [f['offset'] for f in model['fields']]
    if len(set(offsets)) != len(offsets):
        raise ValueError('duplicate field offset')
    for f in model['fields']:
        to = int(f.get('slot') or f['target'], 16) + shift
        struct.pack_into('<i', body, f['offset'], to + f['addend'] - int(model['address'], 16) - f['offset'])
    return bytes(body)


if __name__ == '__main__':
    sys.path.insert(0, str(HERE))
    import verify
    body = place()
    assert body == verify.Node().read(0x2a4c480, 3162)
    if '--write' in sys.argv:
        (HERE / 'placed.bin').write_bytes(body)
    assert (HERE / 'placed.bin').read_bytes() == body
    print('0x2a4c480 3162 bytes equal after placing 73 fields')

"""#3912. Reconcile the 26 relocations with independently decoded operands."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-action-wire-closing-table'))
import close
from unwind_compare_115 import require

START, END = 0x3bee640, 0x3beeb27


def place(node, fields, raw):
    ops = node.operands(START, END)
    require(len(ops) == 26 and sorted(ops) == [r['offset'] for r in fields], 'operand coverage')
    close.check_fields(node, START, fields, ops)
    out = bytearray(raw)
    for field in fields:
        at = field['offset']
        require(raw[at:at+4] == bytes(4) and field['addend'] == -4, 'RELA site')
        destination = int(field['target'], 16)
        if field['kind'] == 9:
            slot = int(field['slot'], 16)
            require(node.dynamic[slot] == (8, destination), 'resolved call')
            destination = slot
        if 'data' in field:
            value = bytes.fromhex(field['data'])
            require(node.body(destination, destination + len(value)) == value, 'constant bytes')
        require(destination == ops[at][1], 'instruction destination')
        struct.pack_into('<i', out, at, destination - START - at - 4)
    require(out == node.body(START, END), 'complete body')
    return bytes(out)


def main(write):
    node = close.Node()
    evidence = json.loads((HERE/'records.json').read_bytes())
    require(evidence['target_sha256'] == close.unwind.SHA256 and node.ends[START] == END, 'target FDE')
    model, = evidence['models']
    raw = (HERE/'bodies.bin').read_bytes()
    require(len(raw) == END-START and sha256(raw).hexdigest() == model['body_sha256'], 'compiled body')
    fields = model['fields']
    placed = place(node, fields, raw)
    print('node #115', close.unwind.SHA256, hex(START), hex(END))
    print('unlinked', sha256(raw).hexdigest(), 'placed', sha256(placed).hexdigest())
    relocs = []
    for i, f in enumerate(fields):
        relocs.append(dict(offset=f['offset'], kind=f['kind'], width=4, addend=-4))
        bad = dict(f, target=hex(int(f['target'], 16)^1))
        try:
            place(node, fields[:i]+[bad]+fields[i+1:], raw)
        except ValueError:
            continue
        raise ValueError('changed target accepted')
    print('26 operands checked, 26 changed destinations rejected')
    for name, data in [('placed.bin', placed), ('relocations.json', (json.dumps(relocs, indent=1, sort_keys=True)+'\n').encode())]:
        if write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)

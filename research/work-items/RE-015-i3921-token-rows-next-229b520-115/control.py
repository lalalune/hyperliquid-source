"""Key-size control: build the harness with 20-byte set keys (feature key20) and compare with the node.

The step 0x229b520 must still be equal, because it never touches a key; the two set functions it calls must not be.
Prints one line per function and fails if the result is not the recorded one (key20-control.json).
"""
import importlib.util, json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('verify', HERE / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
WANT = {'0x229b520': ('Iterator4next', r'6tokens5TokenENCNv.*6listed0E.*Iterator4next'),
        '0x245c110': ('clone_subtree', r'clone_subtreeAhj14_NtNt.*7set_val9SetValZST'),
        '0x24722c0': ('set drop', r'^_RNvXNtNtNt.*8BTreeMapAhj14_NtNt.*7set_val9SetValZSTE.*4Drop4drop')}


def main():
    import re
    node, built, rows = v.Node(), v.rebuild('key20'), []
    for address, (name, pattern) in WANT.items():
        va = int(address, 16)
        size = node.extent(va)
        target = node.read(va, size)
        bodies = {f['body']: f for symbol, found in built.items() if re.search(pattern, symbol) for f in found}
        v.need(len(bodies) == 1, name, len(bodies), 'bodies')
        f = next(iter(bodies.values()))
        masked = {i for r in f['rel'] for i in range(r['offset'], r['offset'] + 4)}
        equal = len(f['body']) == size and all(i in masked or f['body'][i] == target[i] for i in range(size))
        rows.append(dict(address=address, function=name, node_bytes=size, built_bytes=len(f['body']), equal_outside_fields=equal))
        print(address, name, 'node', size, 'built', len(f['body']), 'equal outside relocation fields' if equal else 'different')
    recorded = json.loads((HERE / 'key20-control.json').read_text())
    v.need(rows == recorded['rows'], 'control differs from key20-control.json')
    print('control as recorded: 20-byte keys give the step and not the two set functions')


if __name__ == '__main__':
    main()

"""Two rejected Hip3 builds with exactly the same 12,322-byte parent."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE / 'verify.py'))
from tree import bp, digest, read, require

R, HIGH = V['R'], V['HIGH']
BASE = V['base']
OPTION = V['OPTION'][HIGH]
# Reached helpers failing full body equality in the forced-inline control.
GAPS = {0x3405df0: (714, None), 0x344d750: (705, 7), 0x4871bf0: (351, 64),
        0x49bca60: (13012, None), 0x4d3f800: (158, None), 0x4df44d0: (351, 64)}


def inspect(node, folder, forced):
    image = R['Image'](folder)
    name, pc = V['reader'](image)
    _, obj, sec, rel, final, _, _ = R['check_function'](node, image, HIGH, pc, name)
    require(sec.data() == (HERE / 'bodies.bin').read_bytes(), 'control parent')
    print('forced inline' if forced else 'forwarder', 'parent', hex(HIGH), digest(sec.data()))
    old = json.loads((V['FLOW']['HERE'] / 'flow.json').read_text())['records'][str(HIGH)]
    pins = V['pins'](node, old, HIGH)
    checked, fails = {}, {}

    def helper(addr, linked, label):
        identity = linked, R['function_name'](label)
        if addr in checked:
            require(checked[addr] == identity, 'multiple destinations')
            return
        checked[addr] = identity
        owner, text, _ = image.get(linked, label)
        if addr == OPTION and not forced:
            (jump, _), = V['fields'](owner, text)
            require(text.data() == b'\xe9' + bytes(4) and (jump['kind'], jump['offset'], jump['addend'])
                    == (4, 1, -4) and 'deserialize_option' in jump['symbol'], 'extra jump')
            linked = BASE(read(image.elf, linked, 5, '.text'), linked, jump)
            label = jump['symbol']
            print(hex(addr), '5-byte extra jump', text.data().hex(), 'before 241-byte body')
        if forced and addr in GAPS:
            frame = node.frames[addr]
            target = read(node.elf, addr, frame['end'] - addr, '.text')
            b = text.data()
            diff = None
            if len(b) == len(target):
                cmp = bp.compare(b, target, [r for r, _ in V['fields'](owner, text)])
                diff = cmp['non_relocation_difference_offsets']
            fails[addr] = len(b), None if diff is None else len(diff)
            print(hex(addr), 'length', len(b), 'target', len(target), digest(b), 'fixed differences', diff)
            return
        h = R['check_function'](node, image, addr, linked, label)[0]
        if addr == OPTION:
            require(h['size'] == 241 and h['raw'] == 233 and h['fixed'] == 233, 'Option control')

    for r, section in rel:
        kind, add, addr, dest, role = pins.pop(r['offset'])
        require((r['kind'], r['addend']) == (kind, add), 'field identity')
        local = BASE(final, pc, r)
        if role == 'code':
            helper(dest, image.rel[local] if kind == 9 else local, r['symbol'])
        elif role == 'data':
            R['data_value'](node, image, addr, local, obj, r, section, helper)
    require(not pins and len(checked) == 45 and OPTION in checked and fails == (GAPS if forced else {}),
            'changed control')
    print('45 helpers, direct matches', len(checked) - len(fails) - int(not forced))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('forwarded', type=Path)
    parser.add_argument('inline', type=Path)
    args = parser.parse_args()
    node = R['Target']()
    print('node #115', V['NODE'])
    inspect(node, args.forwarded, False)
    inspect(node, args.inline, True)

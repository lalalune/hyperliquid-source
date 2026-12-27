"""RE-010 #3912. Reconcile both sets of object operands with their #115 instruction sites."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-action-wire-closing-table'))
import close
from unwind_compare_115 import require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
READERS = {
    0x20f00b0: (4570, 101, 'RE-010-node115-multisig-payload-20f00b0', 're-010-multisig-payload-20f00b0-115'),
    0x421af50: (498, 13, 'RE-008-i3912-oid-or-cloid-rmp-421af50-115', 're-008-i3912-oid-or-cloid-rmp-421af50-115'),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def place(node, start, record, source):
    size, count, _, _ = READERS[start]
    end = start + size
    require((record['start'], record['end']) == (start, end) and node.ends[start] == end, 'FDE')
    require(len(source) == size and digest(source) == record['source_body_sha256'], 'unlinked object')
    fields = record['relocations']
    ops = node.operands(start, end)
    require(len(ops) == count and sorted(ops) == [f['offset'] for f in fields], 'operand coverage')
    close.check_fields(node, start, fields, ops)
    data = bytearray(source)
    symbols = {}
    operands = record.get('operands', fields)
    for f, ref in zip(fields, operands, strict=True):
        off = f['offset']
        kind = f.get('kind', f.get('type'))
        require(f['width'] == 4 and kind in (2, 4, 9) and ref['offset'] == off, 'object field')
        require(source[off:off+4] == bytes(4), 'nonzero RELA site')
        _, decoded = ops[off]
        if 'destination' in ref:
            address, name = ref['destination'], ref['symbol']
            require(ref['section'] == node.section(address), 'section')
            if kind == 9:
                relocation = node.dynamic[address]
                if 'got_import' in ref:
                    require(relocation == (6, 0) and ref['got_import'] == name == 'memcpy', 'import')
                else:
                    require(relocation == (8, ref['got_target']), 'GOT relative')
        else:
            address, name = int(ref['target'], 16), ref['probe_symbol']
            if kind == 9:
                require(node.dynamic[address][0] == 8, 'GOT slot')
        require(address == decoded, 'recorded destination')
        # The recorded address includes a possible offset into a literal.
        # A repeated object symbol must give a single base S in S + A - P.
        base = address - 4 - f['addend']
        require(symbols.setdefault(name, base) == base, 'inconsistent symbol base')
        struct.pack_into('<i', data, off, base + f['addend'] - (start + off))
    target = node.body(start, end)
    require(digest(target) == record['target_body_sha256'] and data == target, 'placed bytes')
    return bytes(data), len(symbols)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = close.Node()
    require(digest(node.data) == SHA, 'node digest')
    print('Static Linux x86-64 node #115', SHA)
    for start, (length, count, packet, shard) in READERS.items():
        directory = HERE.parent / packet
        doc = json.loads((directory / 'records.json').read_bytes())
        require(doc['target_sha256'] == SHA, 'record digest')
        record, = doc['records']
        source = (directory / 'bodies.bin').read_bytes()
        placed, symbols = place(node, start, record, source)
        path = HERE / f'{start:x}.bin'
        if args.write:
            path.write_bytes(placed)
        require(path.read_bytes() == placed, 'stored placement')
        if not args.write:
            window, = json.loads((ROOT / 'research/byte-windows' / (shard + '.json')).read_bytes())['windows']
            require(window['source']['path'] == str(path.relative_to(ROOT)), 'registry path')
            require(close.code_state(node, window, start, start+length) == ('filled', count, 0), 'registry state')
            require(close.source(window['prior_candidate']) == source, 'prior object')
        raw = sum(x == y for x, y in zip(source, placed))
        print(f'{start:#x} {length} bytes, {raw} raw before, {length-count*4} fixed, '
              f'{count} displacements, {symbols} symbol bases, {length} equal after placement')
    print('All displacements use #115 destinations. No independent link.')


if __name__ == '__main__':
    main()

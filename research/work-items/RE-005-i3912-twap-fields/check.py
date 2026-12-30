"""RE-005 #3912. Static TWAP Content map dispatch and six scalar callees."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
sys.path.insert(0, str(PACKETS / 'RE-010-alt-action-deserializers'))
import rebuild as R
from byte_progress import require
sys.path.insert(0, str(PACKETS / 'RE-005-node115-error-drop-glue'))
from check import fde_rows

# Wrapper, visitor, extent, table, a/m/s, unboxed a call.
PATHS = [
    (0x3c4b540, 0x39d5fd0, 5416, 0x7a66ec, 0x396e460, 0x396ef80, 0x398c560, 0x39d67e1),
    (0x3c4b690, 0x3a39b90, 7095, 0x7a8554, 0x396ecb0, 0x396fb20, 0x398c430, 0x3a3a4b8),
]
LENGTHS = {0x396e460: 436, 0x396ef80: 354, 0x398c560: 401,
           0x396ecb0: 716, 0x396fb20: 595, 0x398c430: 296,
           0x3bcfe30: 247, 0x3bcff30: 247, 0x3b9cdb0: 452, 0x3b9d730: 452}


def dispatch(image, spec):
    wrapper, start, size, table, asset, minutes, string, direct = spec
    data = image.body(start)
    require(len(data) == size and image.body(wrapper)[50] == 0xe8 and
            image.operand(wrapper, 51) == start, 'wrapper edge')
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ops = {x.address: x for x in cs.disasm(data, start)}
    require(sum(x.size for x in ops.values()) == size, 'incomplete decode')
    ref, = [x for x in ops.values() if x.mnemonic == 'lea' and 'rip' in x.op_str and
            x.address + x.size + x.disp == table]
    labels = [table + x for x in struct.unpack('<7i', image.at(table, 28))]
    require(len(set(labels)) == 7 and all(x in ops for x in labels), 'table bounds')
    string_key, bytes_key = ((0x3bcfe30, 0x3b9cdb0) if start == PATHS[0][1] else (0x3bcff30, 0x3b9d730))
    key_calls = [[hex(x.address), hex(x.operands[0].imm)] for x in ops.values()
                 if x.mnemonic == 'call' and x.operands[0].type == capstone.CS_OP_IMM
                 and x.operands[0].imm in (string_key, bytes_key)]
    require([dst for _, dst in key_calls] == list(map(hex, [string_key, bytes_key, string_key])), 'key calls')
    # Dispatch 6 consumes the pending value and resumes the loop.
    skip = []
    pos = labels[6]
    while len(skip) < 16:
        skip.append(ops[pos])
        pos += ops[pos].size
        if skip[-1].mnemonic == 'jmp':
            break
    require(skip[2].mnemonic == 'cmp' and skip[2].op_str == 'al, 0x16' and
            skip[3].mnemonic == 'je' and skip[-2].mnemonic == 'call' and
            skip[-2].operands[0].imm == 0x3b62630 and skip[-1].mnemonic == 'jmp' and
            start <= skip[-1].operands[0].imm < min(labels), 'skip value and return to loop')
    skip_edges = [hex(x.operands[0].imm) for x in (skip[3], skip[-2], skip[-1])]
    cases = {}
    for key, label, expected in zip('absrmt', labels, (asset, 0x3b62630, string, 0x3b62630, minutes, 0x3b62630)):
        path = []
        pos = label
        for _ in range(40):
            op = ops[pos]
            path.append(op)
            if op.mnemonic == 'call':
                break
            pos += op.size
        require(op.mnemonic == 'call' and op.operands[0].imm == expected, 'scalar or cleanup call')
        dup = next(x for x in path if x.mnemonic in ('je', 'jne')).operands[0].imm
        pos = dup
        literals = []
        for _ in range(22):
            inst = ops[pos]
            if inst.mnemonic == 'lea' and 'rip' in inst.op_str:
                literals.append(pos + inst.size + inst.disp)
            if len(literals) == 3:
                break
            pos += inst.size
        require(image.at(literals[0], 1) == key.encode() and
                b'duplicate field' in image.at(literals[2], 18), 'field order')
        cases[key] = [hex(v) for v in (label, dup, *literals, op.address, expected)]
        if key == 'a':
            index, = [k for k, ins in enumerate(path) if ins.mnemonic == 'cmp' and ins.op_str == 'al, 0x13']
            branch = path[index + 1]
            require(branch.mnemonic == 'jne' and ops[direct].operands[0].imm == asset, 'asset split')
            loc = branch.operands[0].imm
            for _ in range(2):
                require(ops[loc].mnemonic == 'lea', 'direct argument')
                loc += ops[loc].size
            require(loc == direct and ops[loc].mnemonic == 'call', 'unboxed edge')
            cases[key] += [hex(path[index].address), hex(direct)]
    return dict(wrapper=hex(wrapper), visitor=hex(start), length=size, sha256=R.digest(data),
                key_calls=key_calls, table_reference=hex(ref.address), table=hex(table), cases=cases, other=hex(labels[6]), skip_edges=skip_edges)


def target_cfi():
    wanted = {f'pc={a:016x}..{a+n:016x}' for a, n in LENGTHS.items()}
    lines = []
    with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        active = False
        for line in proc.stdout:
            if ' FDE ' in line:
                active = line.split()[-1] in wanted
            if active:
                lines.append(line)
        require(proc.wait() == 0, 'readelf')
    return ''.join(lines)


def collect(image, directory):
    rows, visitors = {}, []
    cfi = target_cfi()
    for path in sorted(directory.glob('twap.twap*.o')):
        unwind = subprocess.check_output(['readelf', '-wF', path], text=True)
        for name, x, fields in R.read_object(path)[0]:
            if '18deserialize_struct' in name:
                visitors.append([len(x), R.digest(x)])
            for a, length in LENGTHS.items():
                if len(x) != length:
                    continue
                target = image.body(a)
                rels = [r for r, _ in fields]
                comp = R.compare(x, target, rels)
                if not comp['relocation_qualified']:
                    continue
                require(a not in rows and len(target) == length, 'duplicate or partial match')
                if length in (247, 452):
                    expected = [(19, 2, -4), (50, 2, 36)] if length == 247 else [
                        (28, 2, -4), (59, 2, 36), (427, 9, -4)]
                    require([(r['offset'], r['kind'], r['addend']) for r in rels] == expected, 'key RELA')
                    if length == 452:
                        slot = image.operand(a, 427)
                        require(slot == 0x64df4a0 and image.pointers[slot] == 0x635de30 and
                                fields[-1][1] == ('symbol', '_rjem_sdallocx'), 'byte buffer free')
                require(all(r['width'] == 4 and r['addend'] in (-4, 36) and r['kind'] in (2, 4, 9)
                            for r in rels), 'RELA mask')
                mask = {r['offset'] + j for r in rels for j in range(4)}
                fixed = set(range(length)) - mask
                for off in (min(fixed), max(fixed)):
                    corrupt = bytearray(x)
                    corrupt[off] ^= 1
                    require(not R.compare(corrupt, target, rels)['relocation_qualified'], 'boundary mutation')
                frame, = fde_rows(cfi, a, a + length)
                frames = fde_rows(unwind, 0, length)
                require(frames == [frame] * (2 if length in (247, 452) else 1), 'CFI')
                refs = []
                for r, (kind, value) in fields:
                    # The two jump tables share a .rodata section. Interpret each
                    # relative to its own base and split the first at byte 40.
                    if length in (247, 452) and kind == 'table':
                        require(len(value) == (30 if r['addend'] == -4 else 20), 'table span')
                        if r['addend'] == -4:
                            value = value[:10]
                    if kind == 'symbol':
                        value = R.short(value)
                    refs.append([r, kind, value, hex(image.operand(a, r['offset']))])
                rows[a] = dict(start=hex(a), name=R.short(name), target=R.digest(target),
                               source=R.digest(x), refs=refs, comparison=comp, cfi=frame)
    require(rows.keys() == LENGTHS.keys(), 'missing helper')
    require(sorted(n for n, _ in visitors) == [5601, 7074], 'visitor controls')
    strict = sorted([len(x), R.digest(x)] for p in (directory / 'strict').glob('twap.twap*.o')
                    for name, x, _ in R.read_object(p)[0]
                    if 'TwapWireSerde' in name and '__FieldVisitor' in name and '9visit_str' in name)
    require([n for n, _ in strict] == [263, 285], 'strict field control')
    print('deny_unknown_fields string visitors:', strict)
    return dict(target=R.SHA, strict=strict, paths=[dispatch(image, p) for p in PATHS], controls=sorted(visitors),
                helpers=[rows[a] for a in LENGTHS])


def check_links(image, paths):
    """Check the existing complete RE-008 bodies at the edges of both wrappers."""
    packet = PACKETS / 'RE-008-fam-a-order-decoders'
    census = json.loads((packet / 'census.json').read_bytes())
    data = (packet / 'bodies.bin').read_bytes()
    for path, parent, sites, codec in zip(
        paths, [0x3a49750, 0x3a2e0c0],
        [(0x3a49be5, 0x3a49d73), (0x3a2e615, 0x3a2e77b)],
        ['serde_json', 'rmp_serde'],
    ):
        wrapper, visitor = (int(path[k], 16) for k in ('wrapper', 'visitor'))
        edges = {site: wrapper for site in sites}
        children = {int(src, 16): int(dst, 16) for src, dst in path['key_calls']}
        for case in path['cases'].values():
            children[int(case[5], 16)] = int(case[6], 16)
        children[int(path['cases']['a'][-1], 16)] = int(path['cases']['a'][6], 16)
        for addr, calls, record in [(parent, edges, 'TwapOrderAction'), (visitor, children, 'TwapWireSerde')]:
            row, = [w for w in census['windows'] if w['start'] == addr]
            target = image.body(addr)
            x = data[row['offset']:row['offset'] + len(target)]
            require(row['record'] == record and codec in row['symbol'] and
                    row['end'] == addr + len(target) and row['body_sha256'] == R.digest(x)
                    and row['target_body_sha256'] == R.digest(target), 'existing FDE pair')
            rels = [dict(offset=r['offset'], width=4, kind=r['type'], addend=r['addend'])
                    for r in row['relocations']]
            require(all(r['kind'] in (2, 4, 9) for r in rels), 'unexpected relocation')
            match = R.compare(x, target, rels)
            require(match['relocation_qualified'] and match['raw_equal_bytes'] == row['raw_equal_bytes'],
                    'existing body mismatch')
            direct = {addr + r['offset'] - 1 for r in rels if r['kind'] == 4 and r['addend'] == -4}
            for site, callee in calls.items():
                require(site in direct and x[site - addr] == image.at(site, 1)[0] == 0xe8 and
                        image.operand(site, 1) == callee, 'direct call mismatch')
            print('RE-008', hex(addr), record, codec, match['equal_non_relocation_bytes'],
                  'fixed bytes, edges', ' '.join(f'{a:#x}->{b:#x}' for a, b in calls.items()))


def verify(image, doc):
    check_links(image, doc["paths"])
    require(doc['target'] == R.SHA and doc['paths'] == [dispatch(image, p) for p in PATHS], 'map')
    require([int(row['start'], 16) for row in doc['helpers']] == list(LENGTHS), 'helper set')
    for row in doc['helpers']:
        a = int(row['start'], 16)
        x = image.body(a)
        require(len(x) == LENGTHS[a] and R.digest(x) == row['target'], 'target hash')
        for r, kind, value, dst in row['refs']:
            require(hex(image.operand(a, r['offset'])) == dst, 'destination')
        tables = [(r['offset'], v) for r, k, v, _ in row['refs'] if k == 'table']
        require(len(tables) == (2 if len(x) in (247, 452) else 1), 'table count')
        for offset, values in tables:
            require(R.refers(image, a, offset, ('table', values)), 'table')
            bad = values.copy()
            bad[0] += 1
            require(not R.refers(image, a, offset, ('table', bad)), 'table mutation')
        print(hex(a), len(x), row['comparison']['equal_non_relocation_bytes'], 'fixed,',
              sum(len(v) for _, v in tables), 'table entries,', max(0, len(row['cfi']) - 1), 'CFI rows')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    print(R.SHA)
    doc = collect(image, args.directory)
    verify(image, doc)
    path = HERE / 'comparison.json'
    if args.write:
        path.write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    require(doc == json.loads(path.read_text(encoding="utf-8")), 'replay')
    print('Two dispatch tables and ten helper comparisons agree. Fourteen table and twenty boundary mutations rejected.')

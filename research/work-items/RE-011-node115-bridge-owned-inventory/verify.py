"""Replay the bridge scope decision for the #115 block finalizer, retaining every mapped FDE."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / 'RE-011-i3917-bridge-json-release'))
import release

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MAPPED = 'RE-011-node115-bridge-mapped-inventory'
PINNED = ITEMS / 'RE-011-node115-agy-bridge-identity-closure'
APP, END, OTHER, DRAIN = 0x5a06600, 0x5486720, 0x54897e0, 0x51fd0d0
need = release.need


def rows(path):
    with path.open() as stream:
        data = list(csv.reader(stream, delimiter='\t'))[1:]
    result = {}
    for a, b, n, *_ in data:
        start, end = int(a, 16), int(b, 16)
        need(end - start == int(n) and start not in result, f'bad row {a}')
        result[start] = end
    return result


def evidence(image, flip=None):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    judge = release.Judge(image)
    blocks, edges = {}, []
    for start, size in [(APP, 6326), (END, 12480), (OTHER, 12544), (0x5a04e40, 6072)]:
        need(image.starts[start] == size, 'FDE')
        code = bytearray(image.read(start, size))
        if flip is not None and start <= flip < start + size:
            code[flip-start] ^= 1
        blocks[start] = {ins.address: bytes(ins.bytes) for ins in md.disasm(bytes(code), start)}
        need(sum(map(len, blocks[start].values())) == size, 'incomplete decode')
    for start, site, expected in [
        (APP, 0x5a067ad, 0x5483f50), (APP, 0x5a06af4, 0x54864a0),
        (APP, 0x5a06db6, END), (APP, 0x5a077e1, 0x5a08720),
        (0x5a04e40, 0x5a055b0, OTHER), (END, 0x5488eab, DRAIN),
    ]:
        ins = blocks[start][site]
        dest = site + len(ins) + struct.unpack('<i', ins[-4:])[0]
        if expected == DRAIN:
            need(ins[:2] == b'\xff\x15' and dest == 0x64ebc78, 'indirect recorder call')
            dest = image.got[dest]
        else:
            need(len(ins) == 5 and ins[0] == 0xe8, 'direct call')
        need(dest == expected and dest in image.starts, 'destination')
        edges.append([hex(start), hex(site), ins.hex(), hex(dest)])
    locations = []
    for start, site, slot, file, line, col in [
        (APP, 0x5a06e58, 0x64b7fb0, 'l1/src/abci/engine.rs', 262, 17),
        (END, 0x5489204, 0x64aa278, 'l1/src/exchange/exchange.rs', 607, 17),
        (OTHER, 0x548c31e, 0x64aa278, 'l1/src/exchange/exchange.rs', 607, 17),
        (END, 0x5489229, 0x64aa1f0, 'l1/src/evm/hyper_evm.rs', 120, 17),
        (OTHER, 0x548c307, 0x64aa1f0, 'l1/src/evm/hyper_evm.rs', 120, 17),
    ]:
        ins = blocks[start][site]
        need(len(ins) == 7 and ins[1] == 0x8d and (ins[2] & 0xc7) == 5, 'RIP-relative lea')
        need(site + 7 + struct.unpack('<i', ins[-4:])[0] == slot, 'location pointer')
        need(judge.location(slot) == (file, line, col), 'location')
        locations.append([hex(site), ins.hex(), hex(slot), file, line, col])
    return edges, locations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = release.engine.Image()
    need(hashlib.sha256(image.data).hexdigest() == SHA, 'target digest')
    edges, locations = evidence(image)
    sources = [rows(ITEMS / MAPPED / 'inventory.tsv'),
               rows(PINNED / 'pinned_functions.tsv'), rows(PINNED / 'pinned_fp_functions.tsv')]
    need([len(group) for group in sources] == [365, 424, 388], 'scope changed')
    need([END in group for group in sources] == [True, False, False], 'caller in gate')
    for other in ('RE-009-node115-abci-mapped-inventory', 'RE-010-node115-exchange-mapped-inventory'):
        need(rows(ITEMS / other / 'inventory.tsv')[END] == OTHER, 'external extent')
    starts = sorted(set().union(*sources))
    need(len(starts) == 574, 'union')
    lines = ['start\tend\tsize\tscope\tmapped\tcounted\tfirst_party']
    for a in starts:
        b = a + image.starts[a]
        need(all(group.get(a, b) == b for group in sources), f'extent {a:#x}')
        flags = [int(a in group) for group in sources]
        scope = 'caller' if a == END else 'first_party' if flags[2] else 'counted' if flags[1] else 'mapped'
        lines.append('\t'.join(map(str, [hex(a), hex(b), b-a, scope, *flags])))
    record = dict(target_sha256=SHA, component='bridge', replaces_scope_of=[MAPPED],
                  external_caller=hex(END), calls=edges, locations=locations)
    for name, text in [('inventory.tsv', '\n'.join(lines)), ('records.json', json.dumps(record, indent=2, sort_keys=True))]:
        path = HERE / name
        if args.write:
            path.write_text(text + '\n')
        need(path.read_text() == text + '\n', name)
    for flip in (0x5a06db7, 0x5488ead, 0x5489207, 0x548c30a):
        try:
            evidence(image, flip)
        except ValueError:
            continue
        raise ValueError(f'accepted altered operand at {flip:#x}')
    print('#115', SHA, '574 FDEs, 365 mapped, 424 counted, 388 first party')
    print('6 calls, 5 Locations, caller 0x5486720..0x54897e0, 4/4 changed operands rejected')


if __name__ == '__main__':
    main()

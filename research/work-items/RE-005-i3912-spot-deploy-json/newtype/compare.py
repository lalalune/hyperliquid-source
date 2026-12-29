"""Static SpotDeployAction compact JSON helper comparison. No registry writes."""
import argparse
import capstone
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
P = ROOT / 'research/work-items/RE-005-i3912-spot-deploy-json'
sys.path.insert(0, str(P))
import check as J

R, require = J.R, J.require
START, CALLER = 0x5127400, 0x53855a0
SIZE = 566


def frames(obj, name):
    E = J.M.load('RE-005-node115-error-drop-glue', 'check.py')
    rel = E.sh('readelf', '-Wr', str(obj)).split("Relocation section '.rela.eh_frame'")[1].split('\n\n')[0]
    offset, = [int(l.split()[0], 16) for l in rel.splitlines()
               if 'R_X86_64_PC32' in l and l.endswith('.text.' + name + ' + 0')]
    # Normal DWARF32 record, initial_location follows length and CIE pointer.
    lines = E.sh('readelf', '-wF', str(obj))
    block, = [s for s in lines.split('\n\n') if s.strip().startswith('%08x ' % (offset - 8))]
    candidate, = E.fde_rows(block, 0, SIZE)
    with subprocess.Popen(['readelf', '-wF', R.NODE], text=True, stdout=subprocess.PIPE) as p:
        target_block = []
        for line in p.stdout:
            if 'pc=%016x..%016x' % (START, START + SIZE) in line:
                target_block.append(line)
                for row in p.stdout:
                    if not row.strip():
                        break
                    target_block.append(row)
        require(p.wait() == 0, 'readelf')
    target, = E.fde_rows(''.join(target_block), START, START + SIZE)
    require(candidate == target and len(target) > 1, 'CFI')
    print('CFI', len(target) - 1, 'rows equal, selected by .rela.eh_frame')
    print(E.lsda(str(obj), name, START))


def show_gap(dest, compiled, target):
    # Compare selected decoded instructions without shifting either comparison window.
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    offsets = {0x509a2b0: ((0xf6,), (0xf6, 0xf8)),
               0x5a29b10: ((0x24, 0xce), (0x24, 0x27, 0xd1, 0xd4))}
    for (data, base), selected in zip(((compiled, 0), (target, dest)), offsets[dest]):
        ins = {i.address - base: i for i in dis.disasm(data, base)}
        for offset in selected:
            op = ins[offset]
            print('target' if base else 'object', hex(op.address), op.bytes.hex(), op.mnemonic, op.op_str)


def compare(image, directory):
    funcs = {}
    for obj in sorted((directory / R.TRIPLE / 'release/deps').glob('alt_action_harness-*.o')):
        if obj.read_bytes()[:4] == b'\x7fELF':
            for name, body, fields in R.read_object(obj)[0]:
                funcs[name] = (obj, body, fields)
    parent, = [n for n, (_, b, _) in funcs.items()
               if '..SpotDeployAction$GT$9serialize17h' in n and len(b) == 6729]
    _, caller_body, caller_fields = funcs[parent]
    require(caller_body == (P / 'bodies.bin').read_bytes(), 'compact parent')
    name, = [v for u, (k, v) in caller_fields if u['offset'] == 110 and k == 'symbol'
             and u['kind'] == 4 and '25serialize_newtype_variant' in v]
    require(image.operand(CALLER, 110) == START and image.at(CALLER + 109, 1) == b'\xe8', 'parent edge')
    obj, body, fields = funcs[name]
    digest = json.loads((P / 'comparison.json').read_text(encoding="utf-8"))['records'][0]['helpers'][hex(START)]['source_sha256']
    require(R.digest(body) == digest and len(body) == SIZE == len(image.body(START)), 'helper identity')
    print('helper', hex(START), R.short(name), digest)
    masks = [f for f, _ in fields]
    require(len(masks) == 12 and all(f['kind'] in (2, 4, 9) and f['addend'] == -4 for f in masks), 'relocs')
    result = R.compare(body, image.body(START), masks)
    require(result['relocation_qualified'], 'comparison')
    print(result)
    require(not R.compare(bytes([body[0] ^ 1]) + body[1:], image.body(START), masks)['relocation_qualified'],
            'opcode control')
    require(not R.compare(body, image.body(START), masks[1:])['relocation_qualified'], 'missing mask')
    for f, (k, v) in fields:
        off = f['offset']
        dest = image.operand(START, off)
        print(off, f['kind'], hex(dest), k, R.short(v) if k == 'symbol' else v)
        if f['kind'] == 4:
            _, child, rel = funcs[v]
            target = image.body(dest)
            print('child', len(child), len(target), R.digest(child), R.digest(target))
            if len(child) == len(target):
                require(R.compare(child, target, [u for u, _ in rel])['relocation_qualified'], 'child')
            else:
                show_gap(dest, child, target)
                require((off, len(child), len(target)) in [(86, 522, 524), (268, 320, 326)], 'extent')
        elif k == 'bytes':
            require(R.refers(image, START, off, (k, v)), 'panic literal')
    section, = [s for s in image.sections if s['name'] == '.rela.dyn']
    relative = {a: b for a, t, b in R.rows(image.at(section['address'], section['size'])) if t == 8}
    loc = image.operand(START, 371)
    length, line, col = struct.unpack('<QII', image.at(loc + 8, 16))
    require((length, line, col) == (59, 641, 42) and
            image.at(relative[loc], length).endswith(b'/z_vendor/serde_json/src/ser.rs'), 'panic location')
    require(relative[image.operand(START, 382)] == 0x1680e60, 'panic GOT')
    print('Location', hex(relative[loc]), length, line, col, 'panic GOT -> 0x1680e60')
    # Evaluate every same-length FDE in this lane, including already registered ones.
    off = [f['offset'] for f in masks]
    hits = {}
    for s, e in sorted(image.ends.items()):
        if 0x5122670 <= s < 0x6400000 and e - s == SIZE and R.compare(body, image.body(s), masks)['relocation_qualified']:
            diff = [o for o in off if image.operand(s, o) != image.operand(START, o)]
            print(hex(s), 'payload', hex(image.operand(s, 268)), 'changed fields', diff)
            hits[s] = diff
    require(hits.pop(START) == [] and len(hits) == 10 and all(d == [268] for d in hits.values()), 'siblings')
    require('TokenSpec$GT$9serialize' in dict((f['offset'], w[1]) for f, w in fields)[268], 'payload')
    spec = image.operand(START, 268)
    require(spec == 0x5a29b10 and all(image.at(image.operand(spec, i), len(key)) == key
            for i, key in [(58, b'name'), (103, b'szDecimals'), (141, b'weiDecimals')]), 'spec keys')
    frames(obj, name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    print('RE-005 #3912 node #115', R.SHA)
    if args.build:
        J.build(args.directory, True)
    compare(R.Image(R.NODE.read_bytes()), args.directory)

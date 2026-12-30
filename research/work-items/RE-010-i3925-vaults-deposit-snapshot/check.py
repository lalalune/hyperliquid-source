"""Static RE-010 #3925 replay. Run at repository root."""
import argparse
import io
import json
from pathlib import Path
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-010-i3917-bridge-voter-vectors')
import collect as c
import growth
import steps
from collect import (Image, checked, destination, digest, pc_rela, reject, relocs,
                     require, size, v, validate)

VEC, STEP = 0x3dda220, 0x37c2a90
GROW, FINISH = c.GROW, growth.FINISH
REFS = {
    VEC: [STEP, c.ERROR, c.ALLOC, STEP, GROW, c.ERROR, c.FREE, c.RESUME],
    STEP: [steps.FRONT, steps.UNWRAP, steps.ASCEND, steps.UNWRAP],
    GROW: [c.ERROR, FINISH, c.ERROR],
    FINISH: [0x64df580, 0x64df588, 0x64df590, c.ALLOC],
}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def decode(body):
    ins = list(DIS.disasm(body, 0))
    require(ins and ins[-1].address + ins[-1].size == len(body), 'partial decode')
    return ins


def edges(node):
    result = []
    for start, length, pc, target in [(0x44ad9e0, 2367, 0x44ade1e, 0x3bcc440),
                                      (0x3bcc440, 354, 0x3bcc480, VEC),
                                      (0x44ad9e0, 2367, 0x44ae243, STEP)]:
        require(size(node, start) == length, 'parent extent')
        require((pc, target) in steps.direct(node, start), 'parent call')
        result.append([start, length, pc, target, node.read(pc, 5).hex()])
    return result


def collector(x, y, fields, t, a):
    # Compare the two instruction streams in order. Keep every unmatched
    # instruction, including the stack slot change and alignment NOP.
    omitted = ({0x8f, 0x129, 0x134, 0x14e, 0x153, 0x172, 0x1dc, 0x31d},
               {0x8f, 0x12e, 0x161, 0x166, 0x30d})
    # Require exact residual instructions, including the first product
    # and its store. No equivalence credit for the alignment.
    expected = (['f20f1011', 'f20f11542478', '4c89642470', 'f20f100c24',
                 'f20f594c2478', 'f2410f114d18', '0f1f4000', '4c8b642470'],
                ['f20f5909', '4c89642478', 'f20f100424', 'f2410f114518', '4c8b642478'])
    sequences, residual = [], []
    for body, skip, base, key, off, count in [
            (x, omitted[0], t, 'target_va', 'node_offset', 210),
            (y, omitted[1], a, 'probe_va', 'offset', 207)]:
        ins = decode(body)
        require(len(ins) == count, 'instruction count')
        # A branch may target the first spill, even where that instruction differs.
        ranks = {}
        seq, diff, branches = [], [], []
        links = {r[off]: r[key] for r in fields}
        for i in ins:
            ranks[i.address] = len(seq)
            raw = bytes(i.bytes)
            if i.address in skip:
                diff.append([i.address, raw.hex(), i.mnemonic, i.op_str])
            elif i.mnemonic == 'call':
                loc = i.address + i.size - 4
                require(raw[:-4] in (b'\xe8', b'\xff\x15') and
                        links.pop(loc) == destination(body, base, loc), 'call target')
                seq.append(raw[:-4])
            elif i.mnemonic.startswith('j'):
                branches.append((len(seq), int(i.op_str, 16)))
                seq.append(i.mnemonic)
            else:
                seq.append(raw)
        require(not links and len(branches) == 24 and len(diff) == len(skip), 'coverage')
        require([d[1] for d in diff] == expected[len(residual)], 'unexpected schedule')
        # Only the first spill is entered at a residual boundary.
        require([b for _, b in branches if b == 0x129] == [0x129] and
                all(b in ranks and (b not in skip or b == 0x129)
                    for _, b in branches), 'branch destination')
        sequences.append((seq, [(j, ranks[b]) for j, b in branches]))
        residual.append(diff)
    require(sequences[0] == sequences[1], 'instruction or branch difference')
    return dict(common=len(sequences[0][0]), branches=sequences[0][1], residual=residual)


def run(node, data):
    probe = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    ranges = []
    for image in (node, probe):
        sec = ELFFile(io.BytesIO(image.data)).get_section_by_name('.text')
        require(sec['sh_flags'] & 4, 'non-executable text')
        ranges.append(range(sec['sh_addr'], sec['sh_addr'] + sec['sh_size']))
    a, = [a for a, (s, _) in probe.symbols.items() if 'SpecFromIterNested' in s]
    mapping = {VEC: a}
    rows = []
    for t, refs in REFS.items():
        a = mapping[t]
        name, n = probe.symbols[a]
        require(n == size(probe, a), 'symbol and FDE')
        x, y = node.read(t, size(node, t)), probe.read(a, n)
        for body, start, extent in [(x, t, ranges[0]), (y, a, ranges[1])]:
            require(start in extent and start+len(body)-1 in extent, 'outside .text')
        offsets = sorted(k-a for k in text if a <= k < a+n)
        targets = ([0x7e, 0x125, 0x13e, 0x264, 0x2fe, 0x364, 0x382, 0x38a]
                   if t == VEC else offsets)
        fields = []
        for o, u, dst in zip(offsets, targets, refs, strict=True):
            src = destination(y, a, o)
            require(destination(x, t, u) == dst and mapping.setdefault(dst, src) == src,
                    'edge split')
            if t == STEP:
                f = steps.check_field(node, probe, text, syms, mapping, a+o, dst, src)
            elif t == VEC:
                f = c.field(node, probe, text, syms, mapping, a+o, dst, src)
            else:
                k, add, idx = text[a+o]
                symbol = syms.get_symbol(idx).name
                if dst == FINISH:
                    pc_rela(text, syms, a+o, src-a-o-4, 4)
                    require(probe.symbols[src][0].endswith('11finish_grow'), 'finish symbol')
                else:
                    fn, suffix = growth.GOT[dst]
                    require((k, add) == (9, -4) and symbol.endswith(suffix) and
                            node.dynamic[dst] == hex(fn) and fn in node.frames and
                            v.meaning(data, probe.sections, probe.dynamic,
                                      probe.symbols, 41, src) == symbol, 'allocator binding')
                f = dict(type=k, addend=add, symbol=symbol, width=4, target_va=dst, probe_va=src)
            fields.append(dict(offset=o, node_offset=u, **f))
        left = node.extract(t, len(x), [dict(r, offset=r['node_offset']) for r in fields])
        right = probe.extract(a, n, fields)
        row = dict(node=left, probe=right, symbol=name, node_bytes=x.hex(),
                   probe_bytes=y.hex(), fields=fields)
        rows.append(row)
        for key in ['common', 'frame'] + (['table'] if left['lsda'] else []):
            b, d = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
            if t == STEP and key == 'frame':
                require(d[4:] == b[4:] + bytes(4), 'tree FDE padding')
            elif t != VEC or key == 'common':
                require(b == d, 'unwind '+key)
        if t == VEC:
            require((len(x), n) == (910, 894), 'unexpected extent')
            row['alignment'] = collector(x, y, fields, t, a)
            require(left['sites'] == [[0,608,0,0],[608,162,872,0],[770,140,0,0]] and
                    right['sites'] == [[0,592,0,0],[592,162,856,0],[754,140,0,0]], 'LSDA')
            for pos in (0x47, 0x7e, 0x8f+2, 0x125, 0x138, 0x254, 0x26a, 0x2ee, 0x354, 0x372, 0x37a):
                bad = bytearray(y)
                bad[pos] ^= 1
                reject(collector, x, bytes(bad), fields, t, a)
            continue
        row['metrics'] = validate(y, x, a, t, fields)
        for j in range(n):
            bad = bytearray(y)
            bad[j] ^= 1
            reject(validate, bad, x, a, t, fields)
        for j in range(len(fields)):
            reject(validate, y, x, a, t, fields[:j]+fields[j+1:])
        reject(validate, y[:-1], x, a, t, fields)
    return dict(target_sha256=v.SHA, callers=edges(node), rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    binary = (c.ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(binary) == v.SHA, 'wrong target')
    node = Image(binary, True)
    first, second = [run(node, (d/'snapshot').read_bytes()) for d in args.builds]
    require(first == second, 'build disagreement')
    raw = json.dumps(first, indent=2)+'\n'
    path = HERE/'records.json'
    if args.write:
        path.write_text(raw, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == raw, 'record drift')
    print(v.SHA, 'two builds agree on four function records')
    for r in first['rows']:
        print(hex(r['node']['start']), len(r['node_bytes'])//2, len(r['probe_bytes'])//2,
              len(r['fields']), r.get('metrics', 'unmatched'))
    print('collector 202 aligned, 24 branches, 8 calls, 8 vs 5 residual instructions')
    print('rejected per build: 11 collector mutations, 931 helper mutations, 11 missing fields, 3 truncations')

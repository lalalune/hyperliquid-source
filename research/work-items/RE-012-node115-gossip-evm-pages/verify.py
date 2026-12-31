"""RE-012. #115 ClientBlock cache, replica live greeting and EVM handoff."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[2] / 'tools'), str(HERE.parent / 'RE-002-node115-std-census')]
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require
from comparison import comparison, read, resolve_import

# Endpoints are inclusive instruction starts.
SPANS = """
2ad29c3-2ad29d0 2ace9ba-2ace9c7 2ad2a3d-2ad2a41 2acea34-2acea38
2ad2ad4-2ad2adb 2aceace-2acead5
2ae27d4-2ae29a5 2ae2a94-2ae2acd 2ae2be1-2ae2cf8 2ae2dd4-2ae2eb0
2ae2f6c-2ae2fcc 2ae3029-2ae3068 2ae316f-2ae318b 2ae32fc-2ae33da 2ae3449-2ae344d
2ae3807 2ae39f4 2ae3cda-2ae3e04
2b3ccdb 2b3cd4c-2b3cdd3 2b3ce35-2b3ce5b
2b201bb-2b201dc 2b20221-2b20330 2b20363-2b20425 2b204ca-2b204e0
2b2058c-2b206e0 2b2070e 2b207a3-2b208c6 2b20900-2b20958
2b209f8-2b20a4e 2b20a83-2b20ade 2b20b74 2b20c60-2b20cf6
2b30ade-2b30ae4 2b30b39-2b30b6e 2b30bc0-2b30bed 2b15920-2b159f4
2e4b127 2e4b19a-2e4b1de 2701100 27012a8 232baa0-232bb4f
"""
EDGES = {
    0x2ad29c3: 0x2ae27c0, 0x2ace9ba: 0x2ae27c0, 0x2ad2a41: 0x2ad30bf, 0x2acea38: 0x2acf0ec,
    0x2ad2adb: 0x2ad3324, 0x2acead5: 0x2acf357, 0x2ae27e6: 0x60409c, 0x2ae297d: 0x6040b4,
    0x2ae288d: 0x43aa84, 0x2ae28a1: 0x64df6e8, 0x2ae290f: 0x2a0db40, 0x2ae2acd: 0x2ae2be1,
    0x2ae2c25: 0x605be2, 0x2ae2c72: 0x6447158, 0x2ae2c7e: 0x2b3ccc0, 0x2b3cd76: 0x6449650,
    0x2b3ce45: 0x64df508, 0x2b3ce5b: 0x64e7718, 0x2b2027b: 0x2b2039e, 0x2b203b3: 0x2a0da50,
    0x2b202ab: 0x2a0da50, 0x2b202c0: 0x2398df0, 0x2b202cd: 0x2b203bd, 0x2b202de: 0x2b20406,
    0x2b202ef: 0x2b20308, 0x2b202fa: 0x64df9f8, 0x2b20302: 0x2b20a83, 0x2b20401: 0x2b204ca,
    0x2b204e0: 0x2b2058c, 0x2b2064d: 0x2398df0, 0x2b2065a: 0x2b20817, 0x2b20686: 0x2b207dc,
    0x2b206e0: 0x2b207b0, 0x2b2070e: 0x4567c0, 0x2b207aa: 0x2b20898, 0x2b207ba: 0x2b207ec,
    0x2b207c6: 0x2b20610, 0x2b207d7: 0x2b20610, 0x2b207e7: 0x2b20900, 0x2b208ac: 0x605c33,
    0x2b208b7: 0x605c29, 0x2b20b74: 0x2b20c60, 0x2b20cee: 0x2b30ad0, 0x2b20cf6: 0x2b348a0,
    0x2ae2ca4: 0x2e4b110, 0x2ae2cb3: 0x2ae3190, 0x2ae2de2: 0x2ae32ab, 0x2ae2e28: 0x2ae32fc,
    0x2ae2e78: 0x2ae2ea2, 0x2ae2e9c: 0x64df508, 0x2ae2fc1: 0x2ae3cc0, 0x2ae3029: 0x2abfeb0,
    0x2ae3032: 0x2ae31b9, 0x2ae318b: 0x2ae2be1, 0x2ae33cb: 0x2ae3cc0, 0x2ae344d: 0x2ae34be,
    0x2ae3807: 0x605c12, 0x2ae3ce1: 0x6040c4, 0x2ae3d6c: 0x6040d4, 0x2ae3d1f: 0x605c43,
    0x2ae3da0: 0x2701050, 0x2ae3ddd: 0x2b7a290, 0x2701100: 0x232baa0, 0x27012a8: 0x232baa0,
    0x232baea: 0x232d8b0, 0x232bb4f: 0x2787e80, 0x2787f29: 0x2cd7fb0,
}
SLOTS = {0x6449650: 0x2b20040, 0x6449668: 0x2b15920, 0x64e7718: 0x5cf5100, 0x64df6e8: 0x141e3a0}
LABELS = {
    0x605be2: 'write_evm_kvs_batch', 0x4567c0: 'evm kvs large kv', 0x605c29: 'kv larger than batch limit',
    0x605c12: 'wrote evm kvs to stream', 0x605c43: 'write evm kv batch',
}
JUMPS = {
    (0x60409c, 0): 0x2ae280f, (0x60409c, 3): 0x2ae2968, (0x60409c, 4): 0x2ae29a0,
    (0x60409c, 5): 0x2ae33b9, (0x6040b4, 0): 0x2ae298d, (0x6040b4, 3): 0x2ae29a5,
    (0x6040c4, 0): 0x2ae3cf1, (0x6040c4, 3): 0x2ae3d5a, (0x6040d4, 0): 0x2ae3d7c,
    (0x6040d4, 3): 0x2ae3dd6,
}


def direct_candidates(im, code):
    sec = im.named['.text']
    start = sec['address']
    data = read(im, start, sec['size'])
    found = {k: [] for k in (0x2ae3cc0, 0x2701050, 0x232baa0, 0x232d8b0, 0x2787e80, 0x2cd7fb0)}
    i = -1
    while (i := data.find(b'\xe8', i+1, len(data)-4)) >= 0:
        dst = start+i+5+struct.unpack_from('<i', data, i+1)[0]
        if dst in found:
            found[dst].append(start+i)
    for dst, pcs in found.items():
        require(pcs == sorted(pc for pc, t in EDGES.items() if t == dst), 'E8 candidates')
        require(all(code[pc].mnemonic == 'call' for pc in pcs), 'direct calls')
    return {hex(k): list(map(hex, v)) for k,v in found.items()}


def inspect(im):
    spans = [tuple(int(v, 16) for v in term.split('-')) for term in SPANS.split()]
    starts = {im.fde(pair[0])[0] for pair in spans} | set(SLOTS.values())
    starts.update(dst for dst in EDGES.values() if 0x1000000 < dst < 0x63f0000 and dst in im.fde_ends)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    fdes, code, selected = {}, {}, set()
    for start in sorted(starts):
        _, end = im.exact_fde(start)
        body = read(im, start, end-start)
        insns = list(md.disasm(body, start))
        require(sum(i.size for i in insns) == len(body), f'FDE {start:#x}')
        fdes[hex(start)] = dict(end=hex(end), offset=im.offset(start), sha256=digest(body))
        code.update({i.address: i for i in insns})
    for pair in spans:
        lo, hi = pair[0], pair[-1]
        require(lo in code and hi in code and im.fde(lo) == im.fde(hi), f'span {lo:#x}..{hi:#x}')
        selected.update(pc for pc in code if lo <= pc <= hi)
    for pc, dst in EDGES.items():
        ins = code[pc]
        target = pc + ins.size + ins.disp if 'rip' in ins.op_str else ins.operands[-1].imm
        require(dst == target, f'operand at {pc:#x}')
        selected.add(pc)
    for slot, dst in SLOTS.items():
        require(im.relative()[slot] == dst, f'slot {slot:#x}')
    for addr, label in LABELS.items():
        require(read(im, addr, len(label)) == label.encode(), f'label {addr:#x}')
    for (addr, idx), dst in JUMPS.items():
        raw = read(im, addr + idx * 4, 4)
        require(addr + int.from_bytes(raw, 'little', signed=True) == dst and dst in code, 'jump entry')
        for i in range(4):
            bad = bytearray(raw)
            bad[i] ^= 1
            require(addr + int.from_bytes(bad, 'little', signed=True) != dst, 'jump control')

    def imm(pc):
        return code[pc].operands[-1].imm

    def disp(pc):
        return code[pc].disp

    producer = im.location(0x6447158, im.relative())
    require(tuple(producer) == ('base/src/lu.rs', 116, 5), 'spawn site')
    require(imm(0x2ae290a) == 1 and imm(0x2ae2ac2) == 0, 'open and cursor')
    require(disp(0x2ae2a94) == disp(0x2ae2bf8) == 0x60, 'handle')
    require(disp(0x2ae2ac2) == disp(0x2ae2c09) == disp(0x2ae2ea9) == disp(0x2ae2eb0)-8 == 0x470,
            'cursor words')
    require(disp(0x2ae2c17) == disp(0x2ae2c1e)-8 == disp(0x2ae2c10), 'worker inputs')
    task = disp(0x2b3ce35)
    require(imm(0x2b3ce3d) == 256 and disp(0x2b3cd7d)-task == disp(0x2e4b1a1) == 16, 'task vtable')
    require(EDGES[0x2b3cd76]+disp(0x2e4b1aa) == 0x6449668, 'result method')
    fields = [disp(0x2b3cdb9)+disp(0x2b3cd50)-disp(0x2b3cdb4),
              disp(0x2b3cdc6), disp(0x2b3cdd3)]
    require(disp(0x2b3cd50)+8 == disp(0x2b3cdc1) == disp(0x2b3cd59)-8 == disp(0x2b3cdce)-8, 'staging')
    require([k-task for k in fields] == [disp(0x2b201bb), disp(0x2b201d8), disp(0x2b201d8)+8]
            == [64, 72, 80], 'worker layout')
    require(imm(0x2b2039e) == 0 and imm(0x2b20291) == 2, 'scan modes')
    require(resolve_import(im, 0x64df9f8, '.rela.dyn', 6) == 'bcmp', 'cursor equality')
    reason = bytearray(imm(0x2b2031c).to_bytes(8, 'little'))
    reason[disp(0x2b20329):] = imm(0x2b20329).to_bytes(4, 'little')
    require(reason == b'rocksdb bug' and len(reason) == imm(0x2b20308), 'cursor mismatch')
    require(imm(0x2b20898) == len(LABELS[0x605c29]) and
            EDGES[0x2b208ac]-EDGES[0x2b208b7] == disp(0x2b208b3) == 10, 'oversize')
    require(imm(0x2b206af) == 1 << imm(0x2b20618) == 1 << imm(0x2ae2e35) == 32, 'row stride')
    require(imm(0x2b206b3) == -1 and imm(0x2b206d9) == 1_000_000 and
            imm(0x2b207a3) == imm(0x2b207b3) == 2_000_000, 'saturating charge and limits')
    for op, pcs in {
        'cmovb': [0x2b206ba, 0x2b206c9, 0x2ae3060], 'cmove': [0x2ae3179],
        'jbe': [0x2b206e0], 'ja': [0x2b207aa, 0x2b207ba],
        'jne': [0x2b202cd, 0x2b202ef, 0x2b2065a, 0x2ae2de2, 0x2ae3032, 0x2ae344d],
        'je': [0x2b2027b, 0x2b202de, 0x2b20302, 0x2b20686, 0x2ae2e28, 0x2ae2e78],
    }.items():
        require(all(code[pc].mnemonic == op for pc in pcs), op)
    for tag, pcs in {
        0x3f: [0x2ae2960, 0x2b20330, 0x2b20425, 0x2b20958],
        0x44: [0x2b2088a, 0x2ae2dde, 0x2ae302e, 0x2ae3449, 0x2ae39f4, 0x2ad2a3d, 0x2acea34],
        0x45: [0x2ae2fcc, 0x2ae33d6, 0x2ae3dfe, 0x2ad29d0, 0x2ace9c7],
        0x46: [0x2e4b127, 0x2b159bf, 0x2e4b1ad, 0x2ae2caf],
    }.items():
        require(all(imm(pc) == tag for pc in pcs), f'tag {tag:#x}')
    result = disp(0x2b20cea) + disp(0x2b30b6a)
    require(result == disp(0x2b15952) == disp(0x2b1597d) == 0x38 and
            imm(0x2b20cd7) == imm(0x2b15985) == 1, 'task completion')
    require(result+disp(0x2b20c8f)-disp(0x2b20ce2) == disp(0x2b15998) == 0x40, 'result tag offset')
    require([disp(pc)-disp(0x2b20ce2)-8 for pc in (0x2b20c97, 0x2b20c9f, 0x2b20ca7, 0x2b20caf)]
            == [8, 16, 24, 32], 'capacity, pointer, count, charge')
    require(disp(0x2ae2ce6)-disp(0x2ae2c99) == 32 and disp(0x2ae2e17) == disp(0x2ae304f), 'charge')
    require(disp(0x2ae2e4d) == -24 and disp(0x2ae2e7a) == -32 and imm(0x2ae2e6e) == 1, 'last key')
    require(imm(0x2ae3381) == -(1 << 63) and disp(0x2ae338b) == disp(0x2ae33b9), 'Done niche')
    require(disp(0x2ae3392)-disp(0x2ae338b) == disp(0x2ae2fa1)-disp(0x2ae2f9a)
            == disp(0x2ae3cf1) == 24 and disp(0x2ae337d) == disp(0x2ae2f6c) == 40, 'same stream')
    require(struct.unpack('<d', imm(0x2ae3db2).to_bytes(8, 'little')) == (60.,), 'write seconds')
    return dict(capstone=cs.__version__, fdes=fdes, spawn_location=producer,
                task_fields=[k-task for k in fields], result_offset=result, compare_import='bcmp',
                mismatch=reason.decode(), direct_e8=direct_candidates(im, code),
                edges={hex(pc): hex(v) for pc, v in EDGES.items()},
                jumps=[[hex(a), i, hex(v)] for (a, i), v in JUMPS.items()], jump_controls=len(JUMPS)*4,
                slots={hex(k): hex(v) for k, v in SLOTS.items()}, labels={hex(k): v for k, v in LABELS.items()},
                instructions={hex(pc): [code[pc].bytes.hex(), code[pc].mnemonic+' '+code[pc].op_str]
                              for pc in sorted(selected)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('objects', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    im = load_image()
    proof = inspect(im)
    records, misses, rebuilt = comparison(im, args.objects)
    doc = dict(target_sha256=SHA256, records=records, extent_mismatches=misses, **proof)
    for name, expected in [('records.json', json.dumps(doc, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', rebuilt.hex()+'\n')]:
        if args.write:
            (HERE / name).write_text(expected)
        require((HERE / name).read_text() == expected, 'evidence drift in ' + name)
    totals = {k: len(proof[k]) for k in ('fdes', 'edges', 'instructions', 'slots', 'jumps')}
    print(SHA256, totals, proof['jump_controls'], 'jump controls')
    for rec in records:
        print(hex(rec['start']), rec['comparison'], rec['mutations'])
    for rec in misses:
        print(hex(rec['start']), rec['comparison'], len(rec['source'])//2, 'vs', rec['end']-rec['start'])

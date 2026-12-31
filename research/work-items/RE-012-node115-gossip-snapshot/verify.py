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
from census import object_functions
from comparison import comparison, read

# Endpoints are inclusive instruction starts.
SPANS = """
2ad617e-2ad61b3 2ad62f2-2ad6307 2ad6d5e-2ad6d93 2ad6ed2-2ad6ee7
2ace509-2ace51a 2ace58d 2ace609-2ace7ae 2ace82e-2ace84a 2ace8c5-2ace8ed
2ad2529-2ad253a 2ad25ab 2ad2627-2ad27cc 2ad2846-2ad2862 2ad28dd-2ad2905
2ad296b-2ad29d8 2ad2a38-2ad2a41 2ad2a7f 2ad2ad4-2ad2adb 2ad2b08 2ad2b4e-2ad2ba3
2ad2ba8-2ad2cbd 2ad2cff-2ad2d02 2ad2fb8 2ad301d-2ad30ba 2ad31e7 2ad323e-2ad332b
2ad4444-2ad4485 2ad47af-2ad48b7 2ace953-2ace9cf 2acea34-2acea38 2acea76 2aceace-2acead5
2aceba5-2acecde 2aced29-2aced2c 2acf04a-2acf0e7 2acf357-2acf35e 2ad087c
4fba301-4fba349 4fba3a2-4fba3b2 4fbab1d-4fbab3a
4fc7f91-4fc80c0 4fc8109-4fc8125 4fc819b-4fc81da 4fc82b4-4fc8307
4fc83a9-4fc844c 4fc84cf-4fc8502 4fbac40-4fbad7f
5649060-56490a7 5649520-5649536 4e44fde-4e45022 4e450b7-4e450fd
4f24a91-4f24a9d 4f24af2-4f24afd 4fc0171-4fc0199 4fc0268-4fc0301
4fc0403-4fc0480 4fc0562-4fc0577 4fc064e-4fc06b6 4fc0730-4fc0759 4fc0768-4fc07c4
2cd6df4-2cd6e1e 2cd6f6d-2cd6f9a 2cd6fa3-2cd702f
2ae27d4-2ae2914 2ae2c25-2ae2c33 1699c10-1699c1d 1696db0-1696df8
15ed960-15ed968 15eda39-15eda77 15edae7-15edafd
"""
EDGES = {
    0x2ad6307: 0x64df508, 0x2ad6ee7: 0x64df508,
    0x2ace58d: 0x6056c8, 0x2ad25ab: 0x6056c8,
    0x2ace646: 0x4594a0, 0x2ad2664: 0x459ac0, 0x2ace740: 0x64e0f70,
    0x2ad275e: 0x64e0f70, 0x2ad2796: 0x5c842e0, 0x2ace778: 0x5c842e0,
    0x2ad446b: 0x2ad47c4, 0x2ad4889: 0x6056f1, 0x2ad087c: 0x6056f1,
    0x2ad296b: 0x603ed0, 0x2ad298c: 0x2ad2ba8, 0x2ad299e: 0x64e7350,
    0x4fba30b: 0x919b6c, 0x4fba349: 0x4fba3a2, 0x4fba3ad: 0x4fc7f80,
    0x4fbab2b: 0x4fc7f80, 0x4fc8082: 0x4fbac40, 0x4fc81aa: 0x4fbac40,
    0x4fbac59: 0x4fbacb3, 0x4fbacce: 0x4fbacfc,
    0x2ace953: 0x603e38, 0x2ace974: 0x2aceba5, 0x2ace985: 0x917534,
    0x2ace996: 0x5648a30, 0x2acebb0: 0x917555, 0x2acebc4: 0x5649060,
    0x56490a7: 0x4e44fd0, 0x4e4500f: 0x5aa6360, 0x4e45022: 0x4e450b7,
    0x4e450f8: 0x4f24a80, 0x4f24a9d: 0x4f24af2, 0x4f24af8: 0x4fc0160,
    0x4fc0295: 0x5a39880, 0x4fc0413: 0x5a39880, 0x4fc02ad: 0x4fc07b1,
    0x4fc042b: 0x4fc07c9, 0x4fc077d: 0x4f09cd0, 0x4fc07bf: 0x59e8790,
    0x2acecde: 0x2b7a140, 0x2ad2cb4: 0x2b7a140, 0x2cd6e10: 0x60be64,
    0x2cd6fd5: 0x2935e30, 0x2cd6ff3: 0x2935e30, 0x2cd7015: 0x2935e30,
    0x2ad2d02: 0x2ad2ed6, 0x2aced2c: 0x2acef00, 0x2ad2fb8: 0x605736,
    0x2ad3024: 0x2ad332b, 0x2ad3037: 0x2ad3245, 0x2ad30ba: 0x2ad29ae,
    0x2acf051: 0x2acf35e, 0x2acf064: 0x2acf278, 0x2acf0e7: 0x2ace9a5,
    0x2ad29c3: 0x2ae27c0, 0x2ace9ba: 0x2ae27c0, 0x2ae27e6: 0x60409c,
    0x2ae286b: 0x1699c10, 0x2ae2881: 0x64e2078, 0x2ae288d: 0x43aa84,
    0x2ae28a1: 0x64df6e8, 0x2ae290f: 0x2a0db40, 0x2ae2c25: 0x605be2,
    0x1696dbd: 0x1696de9, 0x1696de9: 0x459a58, 0x1696df8: 0x64df720,
    0x1699c1d: 0x64df720, 0x2ad2a41: 0x2ad30bf, 0x2acea38: 0x2acf0ec,
    0x2ad2a7f: 0x605768, 0x2ad31e7: 0x605752, 0x2ad2adb: 0x2ad3324,
    0x2acead5: 0x2acf357, 0x2ad2b08: 0x605781, 0x2ad2b7d: 0x64e7290,
    0x2ad3303: 0x64e7290, 0x2ad328c: 0x64e5be0,
}
SLOTS = {
    0x64e7350: 0x4fba2f0, 0x64e7290: 0x4fb52e0, 0x64e5be0: 0x5a8b8e0,
    0x64e2078: 0x1696db0, 0x64df720: 0x167fa70, 0x64df6e8: 0x141e3a0,
    0x64e0f70: 0x15ed960,
}
LABELS = {
    0x6056c8: 'handle_node_connection', 0x6056f1: 'max connection age reached',
    0x919b6c: 'ClientBlock::compute_abci_greeting', 0x917534: 'ReplicaCmd::compute_abci_greeting',
    0x917555: 'ReplicaCmd::compute_no_abci_greeting', 0x605736: 'successfully sent abci_state',
    0x605752: 'could not send evm kvs', 0x605768: 'successfully sent evm kvs',
    0x605781: 'dropping connection after sending abci state',
    0x459a58: 'EvmState', 0x605be2: 'write_evm_kvs_batch',
}
JUMPS = {
    (0x603e38, 0): 0x2ace963, (0x603ed0, 0): 0x2ad297b, (0x60409c, 0): 0x2ae280f,
    (0x60be64, 1): 0x2cd6fa3, (0x60be64, 2): 0x2cd6f6d, (0x60be64, 3): 0x2cd6f88,
}

# LEA source, LEA destination, length, from the two timer wrappers.
COPIES = (
    [(0x2ace65a, 0x2ace661, 0x2ace670), (0x2ace680, 0x2ace678, 0x2ace688),
     (0x2ace678, 0x2ace693, 0x2ace69a), (0x2ace6e4, 0x2ace6eb, 0x2ace6f3),
     (0x2ace836, 0x2ace82e, 0x2ace845), (0x2ace8cd, 0x2ace8c5, 0x2ace8d5),
     (0x2ace8c5, 0x2ace693, 0x2ace8e0)],
    [(0x2ad2678, 0x2ad267f, 0x2ad268e), (0x2ad269e, 0x2ad2696, 0x2ad26a6),
     (0x2ad2696, 0x2ad26b1, 0x2ad26b8), (0x2ad2702, 0x2ad2709, 0x2ad2711),
     (0x2ad284e, 0x2ad2846, 0x2ad285d), (0x2ad28e5, 0x2ad28dd, 0x2ad28ed),
     (0x2ad28dd, 0x2ad26b1, 0x2ad28f8)],
)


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

    timers = []
    for registered, (init, base, take, save, load, put, flag, arg, constant) in enumerate([
        (0x2ad61b3, 0x2ad62f2, 0x2ace513, 0x2ace51a, 0x2ace610, 0x2ace615, 0x2aceace, 0x2ace622, 0x4594a0),
        (0x2ad6d93, 0x2ad6ed2, 0x2ad2533, 0x2ad253a, 0x2ad262e, 0x2ad2633, 0x2ad2ad4, 0x2ad2640, 0x459ac0),
    ]):
        require(imm(init) == registered and disp(init)-disp(base) == disp(take) == 0x15c, 'listener flag')
        require(disp(save) == disp(load) and disp(put) == 0x2f1, 'initial transfer')
        offsets = [disp(put)]
        for src, dst, length in COPIES[registered]:
            require(0 <= offsets[-1]-disp(src) < imm(length), 'copy extent')
            offsets.append(offsets[-1] - disp(src) + disp(dst))
        require(offsets[-1] == disp(flag) == 0x1279, 'close after state')
        raw = read(im, constant, 8)
        seconds, = struct.unpack('<d', raw)
        require(raw == imm(arg).to_bytes(8, 'little') and seconds == [1e10, 86400][registered], 'outer timer')
        timers.append(dict(registered=bool(registered), trace=list(map(hex, offsets)),
                           seconds=seconds, data=hex(constant), raw=raw.hex()))
    require(read(im, 0x43aa84, 5) == bytes.fromhex('c0012fc000'), 'path format')
    require(imm(0x2ae2850) == 2 and imm(0x1696df0) == len(LABELS[0x459a58]), 'EvmState suffix')
    require(imm(0x2ad29d0) == imm(0x2ace9c7) == 69 and imm(0x2ad2a3d) == imm(0x2acea34) == 68, 'send results')
    require(disp(0x4fc8076) == disp(0x4fc819b) == 0x6b0, 'same cache')
    require(disp(0x4fbacb3) == disp(0x4fbad15) == 32 and disp(0x4fbacc7) == 16, 'cache fields')
    require(code[0x4fbac59].mnemonic == 'jno' and code[0x2ad3037].mnemonic == 'jo', 'absent case')
    minimum = -(1 << 63)
    for init, delta, store, tag in [(0x4fc02d4, 0, 0x2cd6fbc, 1),
                                    (0x4fbac5b, disp(0x4fbac77), 0x2cd6f7f, 2),
                                    (0x2ad2ba8, disp(0x2ad2bca), 0x2cd6f9a, 3)]:
        index = imm(init) + delta + imm(0x2cd6df4) + imm(0x2cd6e05)
        require(imm(init) == minimum and index == tag == imm(store), 'wire tag')
    require(imm(0x4fc0452) == minimum, 'second live path')
    # The two earlier words copied by MOVUPD are the last two read by the writer.
    orders = []
    for start, first, pair, out1, out2 in [
        (0x4fc02de, 0x4fc02ba, 0x4fc02c6, 0x4fc02be, 0x4fc02cb),
        (0x4fc045c, 0x4fc0438, 0x4fc0444, 0x4fc043c, 0x4fc0449),
    ]:
        src = {disp(out1)-disp(start): disp(first), disp(out2)-disp(start): disp(pair),
               disp(out2)+8-disp(start): disp(pair)+8}
        order = [src[disp(pc)] for pc in (0x2cd6fc7, 0x2cd6fe5, 0x2cd7007)]
        require(order == [16, 24, 32], 'replica word order')
        orders.append(list(map(hex, order)))
    return dict(capstone=cs.__version__, fdes=fdes, timers=timers, replica_live_order=orders,
                edges={hex(pc): hex(v) for pc, v in EDGES.items()},
                jumps=[[hex(a), i, hex(v)] for (a, i), v in JUMPS.items()], jump_controls=len(JUMPS)*4,
                slots={hex(k): hex(v) for k, v in SLOTS.items()}, labels={hex(k): v for k, v in LABELS.items()},
                instructions={hex(pc): [code[pc].bytes.hex(), code[pc].mnemonic+' '+code[pc].op_str]
                              for pc in sorted(selected)})


def integrated(path):
    (symbol, body, fields), = [(name, b, f) for names, b, f in object_functions(path.read_bytes())
                               for name in names if 'GossipSnapshot17from_client_block' in name]
    return dict(symbol=symbol.split('17h')[0], size=len(body), raw=body.hex(), fields=fields,
                body_sha256=digest(body), comparison='extent mismatch, no credit')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('layout', nargs=2, type=Path)
    parser.add_argument('runtime', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    im = load_image()
    proof = inspect(im)
    record, code = comparison(im, args.layout)
    first, second = map(integrated, args.runtime)
    require(first == second and first['size'] == 267 and args.runtime[0].resolve() != args.runtime[1].resolve(),
            'integrated comparison')
    doc = dict(target_sha256=SHA256, records=[record], integrated=first, **proof)
    for name, expected in [('records.json', json.dumps(doc, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', code.hex()+'\n')]:
        if args.write:
            (HERE / name).write_text(expected)
        require((HERE / name).read_text() == expected, 'evidence drift in ' + name)
    print(SHA256, {k: len(proof[k]) for k in ('fdes', 'edges', 'instructions', 'slots', 'jumps')})
    print(record['comparison'], record['mutations'], proof['jump_controls'], 'jump controls')
    print('two integrated builds', first['size'], first['comparison'])

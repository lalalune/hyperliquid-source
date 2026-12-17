"""RE-012. #115 gossip snapshot receive budgets, submission and completion."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require
from projection import inputs


def read(im, pc, length):
    start = im.offset(pc)
    return im.blob[start:start+length]


# Endpoints are inclusive instruction starts.
SPANS = """
2ad7424-2ad74cf 2ad84bc 2ad8604-2ad86b2 2ad8f6a-2ad8fe6 2ad9013 2ad907b-2ad9137
2ad9155-2ad92a2 2ad92fe-2ad94b6 2ad94f8-2ad9593 2ad9599-2ad95bc 2ad9624-2ad9664
2ad970e-2ad9779 2ad9952-2ad996a 2ad99b3-2ad9ac9 2adaf0d-2adaf6c 2adafa1-2adb1fc
2adb3b4-2adb3f7 2adbd34-2adbd78 2adbda7
2b78910-2b78970 2b78c42-2b78c7e 2b78ec4-2b78ed2 2b78f25-2b78f2a 2b79038-2b7904d
2b791c6-2b791ce 2b79aa3-2b79ace 477f8d1-477f8fc
26ff841-26ff86c 26ff8ed-26ff950 26ffa1b-26ffaa6 26ffafc-26ffb03 26ffbcb-26ffc1e
26ffc5e-26ffc80 2cd79c1-2cd79e9 2cd7ac1-2cd7ae9 232c14e-232c198
232c1c7-232c1eb 232c247-232c29e 232c2c3 2cd7674-2cd76a0 2cd7716-2cd772f
232bd74-232bdda 2a0e68e-2a0e6d0 2a0e720-2a0e72d 2a0e770-2a0e78a
5d3473b-5d3476d 5d347b4 5d34a93 5d3449e
2cb015e 2cb033b-2cb03db 2cb04b5-2cb04e3 2cb0560 2cb0597 2cb10ee
2cb13f7-2cb140f 2cb1437-2cb1500 5a68eb0 5a68ee0 5a69233-5a6924b 5a692ba-5a69358
5a6940d-5a69453 5a695e8 5a698f7-5a699ce 2ae36d4-2ae36e6 2ae370d 2ae375b-2ae3775
"""
EDGES = {
    0x2ad7424: 0x603f5c, 0x2ad744e: 0x2ad9129, 0x2ad7466: 0x603f6c, 0x2ad747d: 0x2ad9387,
    0x2ad7495: 0x603f7c, 0x2ad74cf: 0x2ad93f3, 0x2ad84bc: 0x64df508, 0x2ad8690: 0x64df508,
    0x2ad8fcb: 0x25d3e50, 0x2ad8fde: 0x64e0928, 0x2ad8fe6: 0x2ad90ee, 0x2ad9013: 0x605c5e,
    0x2ad907b: 0x6447c98, 0x2ad9092: 0x64e0b18, 0x2ad90ac: 0x64e0928, 0x2ad90b4: 0x2ad90ee,
    0x2ad90dc: 0x1561530, 0x2ad918a: 0x64e7378, 0x2ad9197: 0x64e7380, 0x2ad91f4: 0x1699c10,
    0x2ad9210: 0x64e2078, 0x2ad921f: 0x43aa84, 0x2ad9231: 0x64df6e8, 0x2ad9269: 0x2a0e110,
    0x2ad93a3: 0x605c55, 0x2ad9452: 0x2b788e0, 0x2ad9470: 0x2adbda7, 0x2ad94b0: 0x2ad94f8,
    0x2ad94b6: 0x2ad99b6, 0x2ad9527: 0x26ff830, 0x2ad9534: 0x2ad996f, 0x2ad9580: 0x2ad99b3,
    0x2ad9639: 0x2adae38, 0x2ad965e: 0x64e6f68, 0x2ad9724: 0x25d3e50, 0x2ad9749: 0x1696b90,
    0x2ad9768: 0x64e09e0, 0x2ad9957: 0x2adb201, 0x2ad996a: 0x2adb239, 0x2ad9a10: 0x1456ae0,
    0x2ad9a4d: 0x2a98450, 0x2ad9ab9: 0x2ac6d10, 0x2ad9ac9: 0x2ad9d9c,
    0x2adaf10: 0x2adafaa, 0x2adaf6c: 0x2ad9a46, 0x2adafa4: 0x2adaf16, 0x2adafaa: 0x64e7390,
    0x2adafe4: 0x2adb087, 0x2adaff4: 0x2adb087, 0x2adb052: 0x64e7398, 0x2adb082: 0x2adafd0,
    0x2adb121: 0x2adbd34, 0x2adb148: 0x605c92, 0x2adb1a2: 0x6447ce0, 0x2adb1db: 0x605cbc,
    0x2adb1f0: 0x64e6f80, 0x2adb1fc: 0x2ad9a46, 0x2adb3bb: 0x2a98450, 0x2adb3f7: 0x2ad9a8c,
    0x2adbd48: 0x2a0e680, 0x2adbd62: 0x2ad9366, 0x2adbd78: 0x2ad9a46,
    0x2b78914: 0x604c44, 0x2b7894f: 0x606ecc, 0x2b78c42: 0x2b780d0, 0x2b78ec4: 0x2b780d0,
    0x2b78c7e: 0x2b79038, 0x2b79043: 0x2b791c6, 0x2b79aa7: 0x2b79b32, 0x2b79ace: 0x64e7790,
    0x477f8fc: 0x4780179, 0x26ff86c: 0x26ff8ed, 0x26ff91b: 0x2cd79c0, 0x26ff934: 0x26ffa1b,
    0x26ff93e: 0x26ffaa8, 0x26ff950: 0x26ffa57, 0x26ffa1b: 0x2cd7660, 0x26ffa2c: 0x232c140,
    0x26ffaa6: 0x26ffafc, 0x26ffb03: 0x26ffbcb, 0x26ffc63: 0x26ffc6f,
    0x232c15c: 0x2cd7ac0, 0x232c17c: 0x232c198, 0x232c189: 0x232c198, 0x232c196: 0x232c1c7,
    0x232c25a: 0x232c36c, 0x2cd7680: 0x232bd60, 0x2cd7725: 0x232bd60, 0x232bd79: 0x2cd7ac0,
    0x232bd99: 0x232bda8, 0x232bda6: 0x232bdd1, 0x2a0e697: 0x64e6f70, 0x2a0e6c2: 0x64e6f78,
    0x2a0e6d0: 0x2a0e720, 0x2a0e77b: 0x64e6f80, 0x2a0e784: 0x64e6f88, 0x2cb015e: 0x26ff830,
    0x2cb033b: 0x64e7390, 0x2cb03db: 0x64e7398, 0x2cb04c7: 0x2cb1437, 0x2cb04e3: 0x2a0e680,
    0x2cb10ee: 0x64e6f68, 0x2cb1458: 0x60f077, 0x2cb14b4: 0x644e080, 0x2cb14eb: 0x60f0a1,
    0x2cb1500: 0x64e6f80, 0x5a692ba: 0x64e7390, 0x5a69358: 0x64e7398, 0x5a6941f: 0x5a698f7,
    0x5a69439: 0x58287c0, 0x5a695e8: 0x64e6f68, 0x5a69918: 0x93b19c, 0x5a69980: 0x64b8cd8,
    0x5a699b9: 0x93b1c6, 0x5a699ce: 0x64e6f80, 0x2ae36e6: 0x2ae3775, 0x2ae370d: 0x605bf5,
    0x2ae375b: 0x6447c38, 0x2ae376f: 0x64e0b18,
}
SLOTS = {
    0x64e0928: 0x1500a60, 0x64e0b18: 0x150b310, 0x64e2078: 0x1696db0, 0x64e7790: 0x477f8c0,
    0x64e7378: 0x5d34c50, 0x64e7380: 0x5d34c70, 0x64e7390: 0x5d34a00, 0x64e7398: 0x5d34a50,
    0x64e6f68: 0x5d34700, 0x64e6f70: 0x5d34d60, 0x64e6f78: 0x5d34410,
    0x64e6f80: 0x5d3a910, 0x64e6f88: 0x5d34da0,
}
LABELS = {
    0x605c55: 'EvmKvsMsg', 0x606ecc: 'tcp_bytes', 0x605bf5: 'rocksdb from tcp stream large',
    0x605c5e: 'receiving evm kvs for checkpoint that already exists',
    **{pc: 'rocksdb from tcp stream too large, exiting' for pc in (0x605c92, 0x60f077, 0x93b19c)},
    **{pc: 'RocksDb too large' for pc in (0x605cbc, 0x60f0a1, 0x93b1c6)},
}
JUMPS = {
    (0x603f5c, 0): 0x2ad7434, (0x603f5c, 3): 0x2ad7453, (0x603f6c, 0): 0x2ad7476,
    (0x603f6c, 3): 0x2ad7482, (0x603f7c, 0): 0x2ad74a5, (0x603f7c, 3): 0x2ad9438,
    (0x604c44, 0): 0x2b78924, (0x604c44, 3): 0x2b789a3, (0x604c44, 4): 0x2b78c34,
    (0x604c44, 5): 0x2b78be6,
}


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

    sites = {}
    for va, line, col in [(0x6447c98,117,9), (0x6447ce0,154,13), (0x644e080,154,13),
                          (0x64b8cd8,154,13), (0x6447c38,95,9)]:
        loc = im.location(va, im.relative())
        require(tuple(loc) == ('node/src/evm_kvs.rs',line,col), 'location')
        sites[hex(va)] = loc
    require(disp(0x2ad867f) == disp(0x2ad8f80) == 0x3b0 and imm(0x2ad8686) == 152, 'stream')
    for store, load in [(0x2ad8610,0x2ad868b), (0x2ad8faf,0x2ad90ee), (0x2ad9129,0x2ad9366),
                        (0x2ad936d,0x2ad7476), (0x2ad93c7,0x2ad74a5), (0x2ad93bc,0x2ad74b3),
                        (0x2ad93f3,0x2ad94f8), (0x2ad93fa,0x2ad94ff), (0x2ad940f,0x2ad9438)]:
        require(disp(store) == disp(load), 'saved field')
    require(imm(0x2ad93bc) == imm(0x2ad93e7) == imm(0x2cb0560) == imm(0x2cb0597) ==
            imm(0x5a68eb0) == imm(0x5a68ee0) == 4_000_000, 'message ceiling')
    require(disp(0x2ad942a)-disp(0x2ad9438) == disp(0x2b7892b) == 32, 'reader input')
    require(disp(0x2b7892f) == disp(0x2b7903f) == disp(0x2b79abd) == 40, 'wire and lz4')
    require(imm(0x2b791c6) == 1 and disp(0x2b791ca) == disp(0x2b79aa3), 'compression flag')
    require(struct.unpack('<d', imm(0x2b78970).to_bytes(8, 'little')) == (40.,), 'timer')
    require(imm(0x26ff8f7) == 1 and disp(0x26ff900)-disp(0x26ff8f7) == 8 and
            disp(0x26ff905)-disp(0x26ff8f7) == 32 and imm(0x26ff905) == 0, 'metered input')
    require(imm(0x2cd79d4) == 4 and imm(0x2cd7ad4) == 8 and imm(0x26ff93a) == 1,
            'fixed scalar charges and Done')
    require(imm(0x232c178)+imm(0x232c181) == 64 and imm(0x232c181) == imm(0x232c1e4) == 5 and
            imm(0x232c256) == -imm(0x232c260) == 32 and imm(0x232c1c7) == imm(0x232c1ce) == 32768,
            'reserve, refund and capacity')
    require(code[0x232c14e].op_str == 'r14, rdx' and code[0x232c270].op_str == 'r14', 'element reader')
    require(imm(0x26ff944) << 8 == 1 << 63 and imm(0x2ad9627) == -(1 << 63), 'Done marker')
    require(imm(0x2ad9a81) == 0x3e and imm(0x2adb3ec) == imm(0x2ad9ac1) == 0x44, 'results')
    require(disp(0x2adb024) == disp(0x2adb10d) == disp(0x2ad935e)+8 == 0x6a0, 'total')
    require(disp(0x2adbd34) + disp(0x2a0e6a9) == disp(0x2ad964e) == 0x678, 'same handle')
    require(imm(0x2a0e720) == imm(0x2adbd55) == -(1 << 63), 'submit success')
    require(disp(0x5d34741) == 0x230 and disp(0x5d34a93) == 16 and disp(0x5d3449e) == 224,
            'storage dispatch offsets')
    for op, pcs in {
        'jae': [0x2b79043], 'jb': [0x477f8fc], 'jbe': [0x232c196, 0x2adb121, 0x2ae36e6],
        'ja': [0x2cb04c7, 0x5a6941f], 'jne': [0x2ad9639, 0x2adaf10], 'je': [0x2adafa4, 0x2adbd62],
        'cmovb': [0x2adb012,0x2adb01c,0x2adb031,0x5a6931a,0x5a69324,0x5a69337],
    }.items():
        require(all(code[pc].mnemonic == op for pc in pcs), op)
    thresholds = {}
    for sh, cmp in [(0x2ae36dc,0x2ae36e0),(0x2adb117,0x2adb11b),(0x2cb04bd,0x2cb04c1),
                    (0x5a69415,0x5a69419)]:
        threshold = (imm(cmp)+1) << imm(sh)
        require(threshold == (50_000_000_000 if sh == 0x2ae36dc else 100_000_000_000), 'threshold')
        thresholds[hex(cmp)] = threshold
    for first, second, offset, literal, last in [
        (0x2adaf40,0x2adaf32,0x2adaf3c,0x2adb1db,0x2adb1e7),
        (0x2cb1405,0x2cb13f7,0x2cb1401,0x2cb14eb,0x2cb14f7),
        (0x5a69241,0x5a69233,0x5a6923d,0x5a699b9,0x5a699c5),
    ]:
        reason = bytearray(imm(first).to_bytes(8, 'little'))
        reason[disp(offset):] = imm(second).to_bytes(8, 'little')
        require(reason == b'empty kv batch', 'empty reason')
        require(read(im, EDGES[literal], 16)+bytes([imm(last)]) == b'RocksDb too large'
                and disp(last) == 16, 'oversize reason')
    lines, totals, witnesses = inputs(im, code)
    raw = ('\n'.join(lines)+'\n').encode()
    record = dict(target_sha256=SHA256, capstone=cs.__version__, fdes=fdes, locations=sites,
                  thresholds=thresholds, cases=len(lines), cases_sha256=digest(raw),
                  outcomes=Counter(s.split()[-2] for s in lines), totals=len(totals),
                  submits=sum(t[1] for t in totals), branch_controls=witnesses,
                edges={hex(pc): hex(v) for pc, v in EDGES.items()},
                jumps=[[hex(a), i, hex(v)] for (a, i), v in JUMPS.items()], jump_controls=len(JUMPS)*4,
                slots={hex(k): hex(v) for k, v in SLOTS.items()}, labels={hex(k): v for k, v in LABELS.items()},
                instructions={hex(pc): [code[pc].bytes.hex(), code[pc].mnemonic+' '+code[pc].op_str]
                              for pc in sorted(selected)})
    return record, raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('checks', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.checks[0].resolve() != args.checks[1].resolve(), 'separate builds')
    proof, raw = inspect(load_image())
    for test in args.checks:
        subprocess.run([str(test.resolve())], input=raw, check=True)
    for name, expected in [('records.json', (json.dumps(proof,indent=2)+'\n').encode()), ('cases.txt',raw)]:
        dest = HERE / name
        if args.write:
            dest.write_bytes(expected)
        require(dest.read_bytes() == expected, 'evidence drift in ' + name)
    print(SHA256, {k:len(proof[k]) for k in ('fdes','edges','instructions','slots','jumps','branch_controls')})
    print({k:proof[k] for k in ('cases','outcomes','totals','submits','jump_controls')})

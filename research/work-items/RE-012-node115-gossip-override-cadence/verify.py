"""RE-012. File tracker construction, UTC trigger, replacement and admission read."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[2] / 'tools'), str(HERE.parent / 'RE-002-node115-std-census')]
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require
from census import object_functions

BUILDER, POLL, TICK, ADMIT = 0x57d25e0, 0x57d2f80, 0x154ce40, 0x5a628d0
# Both endpoints are instruction start addresses.
SPANS = [
    (0x56450c3, 0x56450d4), (0x5645435, 0x5645449),
    (0x56458cb, 0x5645928), (0x56459ee, 0x5645a16),
    (0x5645ab4, 0x5645ad7), (0x5645c56, 0x5645c5e),
    (0x57d2602, 0x57d2656), (0x57d2703, 0x57d2739),
    (0x154ce54, 0x154ce88), (0x154cf74, 0x154cfcf),
    (0x57d2f97, 0x57d305a), (0x57d30b0, 0x57d310a),
    (0x57d311e, 0x57d31c6),
    (0x5a628f8, 0x5a62936), (0x5a62adc, 0x5a62b79),
    (0x5a62c38, 0x5a62c4d), (0x5a62d1c, 0x5a62d2e),
]
EDGES = {
    0x56450c3: BUILDER, 0x56450d4: 0x5645980,
    0x57d260d: 0x64e0a10, 0x57d263d: 0x50dbcb0,
    0x5a62901: 0x5a6293c, 0x5a6291e: 0x64aaee0, 0x5a62925: POLL,
    0x57d2fa3: 0x64e0990, 0x57d2faf: 0x64e0008, 0x57d2fb7: 0x57d3108,
    0x57d2fd0: 0x64e0a10, 0x57d2fdd: 0x57d2ff2, 0x57d2fed: 0x57d310a,
    0x57d302c: 0x57d3108, 0x57d304d: 0x50dbcb0, 0x57d305a: 0x57d311e,
    0x57d30b0: 0x432625, 0x57d30eb: 0x64e0b18, 0x57d319f: 0x57d31a6,
    0x154ce59: 0x154cfbe, 0x154ce88: 0x64e0f70, 0x154cf86: 0x4679d0,
    0x154cfb4: 0x154cfbe, 0x154cfbc: 0x154cfb6,
    0x5a62ae8: 0x5a62b6f, 0x5a62b27: 0x443c67, 0x5a62b69: 0x64e0b18,
    0x5a62c86: 0x443c67, 0x5a62d67: 0x443c67,
}
SLOTS = {0x64e0a10: 0x15027d0, 0x64e0990: 0x1629690, 0x64e0008: TICK,
         0x64e0f70: 0x15ed960, 0x64e0b18: 0x150b310}
CHECKS = {
    0x57d270f: '48b80000000000001440', 0x57d2719: '49894760',
    0x57d271d: '41c7476800000000', 0x57d2725: '49c7477800000000',
    0x57d2f97: '4c8d6760', 0x154cf77: '0f9cc2', 0x154cfa9: '0f92c2',
    0x154cfb4: '7208', 0x154cfcc: '488903', 0x154cfcf: 'b001',
    0x57d300f: '0f9fc0', 0x57d301e: '0f97c0', 0x57d3052: '83bc248000000002',
    0x57d3104: '4c897b78', 0x57d31a6: '48c7437800000000', 0x57d31c3: '40b501',
}


def compiled(path):
    funcs = [(body, relocs) for names, body, relocs in object_functions(path.read_bytes())
             if any('GossipConfigReloader16poll_override_at17h' in key for key in names)]
    require(len(funcs) == 1, 'expected one complete polling FUNC')
    return funcs[0]


def inspect(im):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True

    def read(pc, size):
        i = im.offset(pc)
        return im.blob[i:i + size]

    fdes, code, selected = {}, {}, set()
    hosts = {im.fde(pc)[0] for pc in EDGES} | {0x50dbcb0, 0x15027d0, 0x15ed960}
    for start in sorted(hosts):
        _, end = im.exact_fde(start)
        raw = read(start, end-start)
        fdes[hex(start)] = dict(end=hex(end), offset=im.offset(start), sha256=digest(raw))
        decoded = list(decoder.disasm(raw, start))
        require(sum(i.size for i in decoded) == len(raw), f"FDE decode {start:#x}")
        code.update({i.address: i for i in decoded})
    for start, last in SPANS:
        require(start in code and last in code and im.fde(start) == im.fde(last), f"span {start:#x}")
        selected.update(pc for pc in code if start <= pc <= last)
    for pc, target in EDGES.items():
        ins = code[pc]
        dst = pc + ins.size + ins.disp if 'rip' in ins.op_str else ins.operands[-1].imm
        require(dst == target, f"edge {pc:#x}")
        selected.add(pc)
    slots = im.relative()
    for pc, target in SLOTS.items():
        require(slots[pc] == target, f"relocation {pc:#x}")
    location = im.location(0x64aaee0, slots)
    require(location == ('node/src/gossip_config.rs', 103, 32), 'gossip read location')
    for pc, s in [(0x443c67, b'(Last load of FileModTimeTracker failed: \xc0\0'),
                  (0x432625, b'&Error updating FileModTimeTracker for \xc0\x02: \xc0\0')]:
        require(read(pc, len(s)) == s, f"diagnostic {pc:#x}")

    def check(pc, data):
        require(data.hex() == CHECKS[pc], f"changed instruction {pc:#x}: {data.hex()}")

    controls = 0
    for pc in CHECKS:
        raw = code[pc].bytes
        check(pc, raw)
        selected.add(pc)
        for index in range(len(raw)):
            mutant = bytearray(raw)
            mutant[index] ^= 1
            try:
                check(pc, mutant)
            except ValueError:
                controls += 1
            else:
                raise ValueError(f"bad control {pc+index:#x}")
    seconds, = struct.unpack('<d', code[0x57d270f].bytes[2:])
    require(seconds == 5.0, 'seconds')
    threshold = int(seconds * 1_000_000_000)
    dates = struct.unpack('<iII', read(0x4679d0, 12))
    require(dates == (0x7fffd6de, 86399, 999999999), 'upper bound')
    return dict(target=SHA256, capstone=cs.__version__, location=location,
                fdes=fdes, controls=controls, delay_seconds=seconds, max_time=dates,
                check_at_elapsed_ns=[[n, n > threshold] for n in
                                     (-1, 0, threshold-1, threshold, threshold+1)],
                edges={hex(pc): hex(dst) for pc, dst in EDGES.items()},
                relative={hex(pc): hex(dst) for pc, dst in SLOTS.items()},
                instructions={hex(pc): [code[pc].bytes.hex(), code[pc].mnemonic + ' ' + code[pc].op_str]
                              for pc in sorted(selected)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('objects', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    im = load_image()
    proof = inspect(im)
    require(not args.objects[0].samefile(args.objects[1]), 'provide distinct objects')
    first, second = map(compiled, args.objects)
    require(first == second, 'compiler outputs differ')
    body, relocs = first
    _, end = im.exact_fde(POLL)
    original = im.blob[im.offset(POLL):im.offset(POLL)+end-POLL]
    require(len(body) != len(original), 'review a new equal-length comparison')
    proof['comparison'] = dict(source_bytes=len(body), source_sha256=digest(body),
        raw_equal=False, normalization=None, reason='different extents', target_bytes=len(original),
        target_hex=original.hex(), source_relocations=relocs)
    for filename, text in [('rebuilt.hex', body.hex()+'\n'),
                           ('records.json', json.dumps(proof, indent=2, sort_keys=True)+'\n')]:
        if args.write:
            (HERE / filename).write_text(text)
        require((HERE / filename).read_text() == text, 'stale ' + filename)
    print(SHA256, {key: len(proof[key]) for key in ('fdes', 'instructions', 'edges', 'relative')})
    print(proof['controls'], 'rejected local byte controls, two builds, different extents',
          len(body), len(original))


if __name__ == '__main__':
    main()

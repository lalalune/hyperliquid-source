"""RE-012. Map selected listener outcomes to both #115 greeting writers."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require

# Hex VA pairs include both instructions. These are excerpts, not body matches.
SPANS = """
2ad16c4-2ad16cf 2ad1774-2ad17db 2ad185b-2ad18c3 2ad1917-2ad1a84
2ad1a89-2ad1ac4 2ad1ac9-2ad1dfb 2ad1f84-2ad1f9d 2ad20a7-2ad2108
2ad23e7-2ad249b 2ad2516 2ad2627 2ad2678-2ad2716 2ad2846-2ad2862
2ad28dd-2ad2905 2ad2964-2ad29a9 2ad2ba8-2ad2cbd 2ad2cff-2ad2d02
2b7a145-2b7a1b7 2700cce-2700ce8 2700d66-2700d70 232b889-232b89d 232b908-232b91a
2cd6df4-2cd6e1e 2cd6f88-2cd6f9a 5a6436d-5a64408 5a64495-5a64567
5aa6cab-5aa6cc8 5aa7320-5aa734f 59650c5-596519d 5965a95-5965b6d
5a935f1 5a9376b-5a93779 5a92c11 5a92d8b-5a92d99 5a645ee-5a64708
58619bc-58619e0 4e49fcc-4e49fd4 4e4a04b-4e4a053 58238b3-58238d6
5823950-5823973 5820424-582044e 5820572-58205be 582064b-582065d
"""
EDGES = {
    0x2ad1782: 0x2ad188e, 0x2ad17a3: 0x64e7348, 0x2ad17ab: 0x2ad1cdd,
    0x2ad17db: 0x2ae0920, 0x2ad185f: 0x2ad1917, 0x2ad1880: 0x64e7318,
    0x2ad1888: 0x2ad1ac9, 0x2ad1a2d: 0x605615, 0x2ad1a84: 0x2ad1dd8,
    0x2ad1ad9: 0x2ad1b7a, 0x2ad1b64: 0x2ad1c5d, 0x2ad1b75: 0x2ad1c5d,
    0x2ad1cd2: 0x64e7330, 0x2ad1d1d: 0x6055cf, 0x2ad1dd2: 0x64e7330,
    0x2ad20da: 0x64e7338, 0x2ad20e9: 0x2ad23e7, 0x2ad240d: 0x60567b,
    0x2ad296b: 0x603ed0, 0x2ad298c: 0x2ad2ba8, 0x2ad299e: 0x64e7350,
    0x2ad2c6c: 0x60570b, 0x2ad2cb4: 0x2b7a140, 0x2b7a14f: 0x604cac,
    0x2b7a182: 0x2700cc0, 0x2b7a1b7: 0x2b7a290, 0x2700ce8: 0x2700d66,
    0x2700d70: 0x232b860, 0x232b91a: 0x2cd6de0, 0x2cd6e10: 0x60be64,
    0x5a64534: 0x5aa6ca0, 0x5a64546: 0x5aa7320,
    0x5aa6cc8: 0x5965080, 0x5aa734f: 0x5965a50,
    0x59650f4: 0x64b98f0, 0x5965ac4: 0x64ba1b0,
    0x5a93779: 0x5a645e0, 0x5a92d99: 0x5a645e0,
    0x5a645f8: 0x939578, 0x5a64619: 0x93acba, 0x5a646b2: 0x58619b0,
    0x5a646f9: 0x5ab6ce0, 0x58619e0: 0x4e49fc0, 0x4e49fd4: 0x4e4a04b,
    0x4e4a053: 0x58238a0, 0x5823953: 0x5820410, 0x5820440: 0x935bb4,
}
SLOTS = {
    0x64e7318: 0x5a628d0, 0x64e7330: 0x5a64350, 0x64e7338: 0x4fac710,
    0x64e7348: 0x4fb98f0, 0x64e7350: 0x4fba2f0,
    0x64b98f0: 0x5a935e0, 0x64ba1b0: 0x5a92c00,
}
LABELS = {
    0x605615: 'closing gossip stream because failed to verify peer',
    0x6055cf: 'closing gossip stream because no quorum yet',
    0x60567b: 'closing gossip stream because peer is already connected',
    0x60570b: 'send abci greeting', 0x93acba: 'connection_limit_checks error',
    0x93acd7: 'could not send rejection greeting',
}
JUMPS = {
    (0x603ed0, 0): 0x2ad297b, (0x604cac, 0): 0x2b7a15f, (0x939578, 0): 0x5a64608,
    (0x60be64, 3): 0x2cd6f88, (0x935bb4, 2): 0x582058d, (0x935bb4, 4): 0x5820572,
    (0x935bb4, 5): 0x582064b,
}


def inspect(im):
    def read(pc, n):
        file_offset = im.offset(pc)
        return im.blob[file_offset:file_offset+n]

    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    spans = [tuple(int(v, 16) for v in field.split('-')) for field in SPANS.split()]
    hosts = {im.fde(pair[0])[0] for pair in spans} | set(SLOTS.values())
    hosts.update([0x2b7a290, 0x5ab6ce0, 0x2ae0920])
    fdes, code, selected = {}, {}, set()
    for start in sorted(hosts):
        _, end = im.exact_fde(start)
        body = read(start, end-start)
        insns = list(decoder.disasm(body, start))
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
    slots = im.relative()
    for pc, target in SLOTS.items():
        require(slots[pc] == target, f'slot {pc:#x}')
    for pc, name in LABELS.items():
        require(read(pc, len(name)) == name.encode(), f'label {pc:#x}')

    def check_jump(table, index, raw):
        destination = table + struct.unpack('<i', raw)[0]
        require(destination == JUMPS[table, index] and destination in code, 'jump mismatch')

    controls = 0
    for table, index in JUMPS:
        raw = read(table + 4*index, 4)
        check_jump(table, index, raw)
        for n in range(4):
            mutated = bytearray(raw)
            mutated[n] ^= 1
            try:
                check_jump(table, index, mutated)
            except ValueError:
                controls += 1
            else:
                raise ValueError('mutated entry survived')

    # Trace the initial send_abci byte through the two timer copies.
    def disp(pc):
        return code[pc].disp

    def imm(pc):
        return code[pc].operands[-1].imm

    require(disp(0x2ad1895) == disp(0x2ad1793) == 0x2206, 'state flag')
    require(disp(0x2ad1a92) == disp(0x2ad2516) == 0x26, 'stack transfer')
    offset = disp(0x2ad2627)
    trace = [hex(offset)]
    for src, dst, length in [
        (0x2ad2678, 0x2ad267f, 0x2ad268e), (0x2ad269e, 0x2ad2696, 0x2ad26a6),
        (0x2ad2696, 0x2ad26b1, 0x2ad26b8), (0x2ad2702, 0x2ad2709, 0x2ad2711),
        (0x2ad284e, 0x2ad2846, 0x2ad285d), (0x2ad28e5, 0x2ad28dd, 0x2ad28ed),
        (0x2ad28dd, 0x2ad26b1, 0x2ad28f8),
    ]:
        require(0 <= offset - disp(src) < imm(length), 'flag outside copy')
        offset += disp(dst) - disp(src)
        trace.append(hex(offset))
    require(offset == disp(0x2ad2985) == 0x1278, 'final state flag')
    # On the direct rejection path the stream precedes the 0xa0-byte greeting.
    require(imm(0x5a64384) == disp(0x5a6460b) == 0x98, 'task greeting offset')
    require(imm(0x5a64384) + imm(0x5a64394) == imm(0x5a643eb) == 0x138, 'payload')
    require(disp(0x596512a) + disp(0x59650c5) - disp(0x5965132) - disp(0x596517e)
            == disp(0x5a9376b) == disp(0x5a92d8b) == 0x38, 'future base')
    require(imm(0x2ad1886) == 3 and imm(0x2ad1c80) == imm(0x2ad1ad0) == 2, 'gate')
    require(code[0x2ad1c88].mnemonic == 'sete' and code[0x2ad1d99].mnemonic == 'inc', 'selection')
    require(code[0x2ad1c95].op_str == 'rax, rcx', 'niche addition')
    mask = (1 << 64) - 1
    minimum = 1 << 63
    values = {
        'no_quorum': (imm(0x2ad1d8f) + 1) & mask,
        'live': (imm(0x2ad2ba8) + disp(0x2ad2bca)) & mask,
    }
    for reason, label in enumerate(('capacity', 'membership', 'state_quota')):
        values[label] = (imm(0x2ad1c8b) + imm(0x2ad1c98) + (reason == imm(0x2ad1c80))) & mask
    results = {}
    for label, word in values.items():
        success = label == 'live'
        base, bias = (0x60be64, 0x2cd6df4) if success else (0x935bb4, 0x5820424)
        require(word >= minimum and imm(bias) == minimum-1, 'unit niche')
        index = (word + imm(bias) + imm(0x2cd6e05 if success else 0x5820435)) & mask
        entry = JUMPS[base, index]
        store = code[entry + 0x12]
        require(store.mnemonic == 'mov' and store.op_str.startswith('byte ptr [rcx + rsi], ')
                and store.operands[1].imm == index, f'writer {entry:#x}')
        results[label] = dict(niche=hex(word), writer=hex(store.address), wire=index)
    return dict(target=SHA256, capstone=cs.__version__, fdes=fdes, controls=controls,
                dispatch=results, state_flag_offsets=trace,
                slots={hex(k): hex(v) for k, v in SLOTS.items()},
                edges={hex(k): hex(v) for k, v in EDGES.items()},
                jumps=[[hex(t), i, hex(v)] for (t, i), v in JUMPS.items()],
                labels={hex(k): v for k, v in LABELS.items()},
                instructions={hex(pc): [code[pc].bytes.hex(), code[pc].mnemonic + ' ' + code[pc].op_str]
                              for pc in sorted(selected)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    proof = inspect(load_image())
    record = HERE / 'records.json'
    text = json.dumps(proof, indent=2, sort_keys=True) + '\n'
    if args.write:
        record.write_text(text)
    require(record.read_text() == text, 'stale record')
    print(SHA256, {k: len(proof[k]) for k in ('fdes', 'instructions', 'edges', 'slots', 'jumps')})
    print(proof['controls'], 'changed jump bytes rejected', proof['dispatch'])

"""RE-012. Local checkpoint admission, root bypass and gossip status round."""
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
from projection import rows, controls


def read(im, pc, length):
    start = im.offset(pc)
    return im.blob[start:start+length]


# Endpoints are inclusive instruction starts.
SPANS = """
2af474b-2af4797 2b41c27-2b41c63
2adce40-2adceae 2adcf0c-2add057 2add0c2-2add11d 2add289-2add2de 2add355-2add36c
2add47d-2add554 2add5d6-2add5e5 2add69c-2add6a8 2add838-2add8cc
2add8e6-2adda17 2adda94 2addb77-2addddd 2adde6b 2addf6b-2addfec 2ade081
2ade12d-2ade179 2ade200 2ade2d5-2ade34e 2ade3ca 2ade44f-2ade4a4 2ade561-2ade574
2adeb4b-2adeb71 2adebb8-2adecb2 2aded30 2adee15-2adeeb0 2adef13-2adefc4
2adf020-2adf052 2adf0b7-2adf0c9 2adf122-2adf1f0 2adf27a 2adf351-2adf36d
2adf571-2adf598 2adf607 2adf6db-2adf9f5 2adfac8-2adfb6b 2adfc84-2adfca4
2adfd15-2adfd8c 2ae011e-2ae01ad 2ae026d-2ae02af 2ae0451-2ae0477
2a90a6e-2a90a98 2a90ad5-2a90c51 162a9a0-162aa6b 1629690-162975c
2b6aa1f-2b6aae6 2b6abca-2b6abea 26ff2c9-26ff326 26ff3b3-26ff3d1 26ff616-26ff63f
2e466b0-2e469a8 2ce1730-2ce1989 2c7c740-2c7c7db 2cd5190-2cd51f4
2dbdf80-2dbdf91 2dbe108-2dbe139 2dbe1c6-2dbe1d4 2dbe238-2dbe296
2dbe342-2dbe380 24cc5b0-24cc722
"""
EDGES = {
    0x2af4797: 0x2adce40, 0x2b41c63: 0x2adce40, 0x2adce75: 0x603fc4,
    0x2adcf22: 0x603fd4, 0x2adcf58: 0x605a23, 0x2adcfc5: 0x603fe4,
    0x2add057: 0x2adebe2, 0x2add0c2: 0x603ff4, 0x2add11d: 0x2add8e6,
    0x2add36c: 0x60597d, 0x2add4ad: 0x2add69c, 0x2add4b8: 0x605992, 0x2add4c7: 0x2add6a8,
    0x2add4ef: 0x2add6a8, 0x2add51d: 0x2ade17e, 0x2add527: 0x2add554, 0x2add54e: 0x2ade17e,
    0x2add5d6: 0x457b20, 0x2add6a1: 0x6059b5, 0x2add76a: 0x6059e6,
    0x2add95b: 0x64e73a0, 0x2add9e7: 0x458f28, 0x2add9f6: 0x2addc54,
    0x2adda11: 0x2ade561, 0x2adda17: 0x2addc5e, 0x2adda94: 0x60592f,
    0x2addbc0: 0x2754c70, 0x2addbc8: 0x64e4f08, 0x2addbe0: 0x2754e50,
    0x2addbec: 0x64e4f10, 0x2addc0b: 0x458d80, 0x2addc18: 0x2addc5e,
    0x2addc37: 0x604008, 0x2addc76: 0x2ade132, 0x2addc95: 0x64e0f70,
    0x2addcf5: 0x64e0f78, 0x2addd61: 0x64e0aa0, 0x2adddb2: 0x64e0990,
    0x2adddc0: 0x2addf88, 0x2adddcd: 0x2addf88, 0x2adddd7: 0x2addf90,
    0x2adde6b: 0x60595b, 0x2addf8a: 0x2addddd, 0x2addfb6: 0x64e73a8,
    0x2addfd4: 0x64e73b0, 0x2addfec: 0x2323340, 0x2ade081: 0x6059d3,
    0x2ade13c: 0x2ade2d5, 0x2ade161: 0x604018, 0x2ade200: 0x60595b,
    0x2ade34e: 0x3d6dc40, 0x2ade3ca: 0x605a0b, 0x2ade4a4: 0x2adcf3c,
    0x2ade561: 0x5eadd9, 0x2adeb5d: 0x2a90a50, 0x2adebdc: 0x2add05d,
    0x2adec91: 0x2adf588, 0x2aded30: 0x605a7f, 0x2adee64: 0x2ae0100,
    0x2adee73: 0x2adfca9, 0x2adef69: 0x2adf020, 0x2adef78: 0x2adf020,
    0x2adf048: 0x605a8e, 0x2adf1e1: 0x2adf36d, 0x2adf1f0: 0x2adf750,
    0x2adf27a: 0x605a34, 0x2adf362: 0x2adec97, 0x2adf582: 0x2adec97,
    0x2adf607: 0x605a47, 0x2adf6e6: 0x2adf707, 0x2adf6e8: 0x2adf9b9,
    0x2adf701: 0x2adf9b9, 0x2adf7a2: 0x2dbdf80, 0x2adf7c0: 0x2adec97,
    0x2adf8d3: 0x23898c0, 0x2adf9eb: 0x605a53, 0x2adfb6b: 0x2adfd15,
    0x2adfca4: 0x2adeb4b, 0x2adfd8c: 0x2add289, 0x2ae011e: 0x604028,
    0x2ae0153: 0x605aac, 0x2ae0199: 0x4593e8, 0x2ae02af: 0x64e0f70,
    0x2ae0454: 0x2b69d20, 0x2a90a6e: 0x603368, 0x2a90c51: 0x64e13a0,
    0x2b6aa53: 0x26ff210, 0x2b6aae6: 0x2b6abca, 0x26ff308: 0x2e466b0,
    0x26ff3b3: 0x2e466b0, 0x26ff616: 0x2e466b0, 0x2e466c0: 0x2cd79c0,
    0x2e4675c: 0x2e46943, 0x2e46765: 0x2e4696e, 0x2e46771: 0x2ce1730,
    0x2ce1749: 0x2cd7ac0, 0x2ce1768: 0x2cd7ac0, 0x2ce1788: 0x2cd7ac0,
    0x2ce17a8: 0x2cd7ac0, 0x2ce1843: 0x2cd7ac0, 0x2c7c771: 0x60f59c,
    0x2c7c778: 0x644efc0, 0x2c7c77f: 0x459180, 0x2c7c78d: 0x60f574,
    0x2c7c794: 0x60f580, 0x2c7c7bd: 0x60f58f, 0x2cd51cc: 0x60e9be,
    0x2cd51f4: 0x60f540, 0x2dbe119: 0x24cc5b0, 0x2dbe1d4: 0x2dbe238, 0x2dbe380: 0x2dbe264,
}
SLOTS = {
    0x64e73a0: 0x3c13610, 0x64e4f08: 0x3c374e0, 0x64e4f10: 0x3bec320,
    0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0,
    0x64e0990: 0x1629690, 0x64e73a8: 0x5646000, 0x64e73b0: 0x565c340,
    0x64e13a0: 0x5cf2150, 0x644efd8: 0x2cd5190,
}
LABELS = {
    0x5eadd9: 'assertion failed: freeze_height >= self.locus.context.height()',
    0x60592f: 'applying hardfork to frozen local abci_state', 0x60595b: 'initializing with local abci_state',
    0x457b20: 'initializing for network upgrade', 0x60597d: 'queried gossip status',
    0x605992: 'local height is from stale hardfork', 0x6059b5: 'local height is too far behind',
    0x6059d3: 'using root node ips', 0x6059e6: 'considering local abci state as stale',
    0x605a0b: 'using validator node ips', 0x605a23: 'gossip rpc status', 0x605a34: 'no status from node',
    0x605a47: 'got statuses', 0x605a53: 'unable to find at least 2 valid rpc statuses',
    0x605a7f: 'querying status', 0x605a8e: 'incorrect rpc response variant', 0x605aac: 'gossip_rpc_request',
    0x60f574: 'GossipStatus', 0x60f580: 'hardfork_height', 0x60f58f: 'latest_height',
    0x459180: 'hardfork', 0x60f59c: 'latest_consensus_round', 0x60e9be: 'version', 0x60f540: 'round',
}
JUMPS = {
    (0x603fc4, 0): 0x2adce92, (0x603fd4, 0): 0x2adcf32, (0x603fe4, 0): 0x2adcfd5,
    (0x603ff4, 0): 0x2add0d2, (0x604008, 0): 0x2addc47, (0x604018, 0): 0x2ade171,
    (0x604028, 0): 0x2ae012e, (0x603368, 0): 0x2a90a7e,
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

    timers = []
    for addr, seconds in [(0x458f28, 540), (0x458d80, 840), (0x4593e8, 10)]:
        raw = read(im, addr, 8)
        require(struct.unpack('<d', raw) == (seconds,), 'seconds')
        timers.append([hex(addr), seconds, raw.hex()])
    require(imm(0x2ae0175) == int.from_bytes(raw, 'little'), 'RPC request timeout')
    require(imm(0x2adcf7c).to_bytes(8,'little') == struct.pack('<d',2.0), 'retry')
    require(disp(0x2af4772)-disp(0x2af4782) == disp(0x2b41c3f)-disp(0x2b41c51)
            == disp(0x2adce99) == 0x80 and imm(0x2b41c3f) == 0, 'caller binding')
    require(disp(0x2addc6f)==disp(0x2add516)==0xf88, 'validator flag')
    require(disp(0x2adcea0)==disp(0x2addc67)==disp(0x2addf95)==0x88, 'root config')
    require(imm(0x2adee34)==imm(0x2e466e6)==imm(0x2e46943)==imm(0x2adf1e7)==2, 'status')
    require(imm(0x2adef6f)==0x27 and imm(0x2e46997)==imm(0x2b6aa60)==5, 'inner tag check')
    require(imm(0x2adf052)==imm(0x2adf9f5)==47 and imm(0x2b6abea)==imm(0x2adf1dd)==68, 'result')
    require(imm(0x2dbe128)==64 and imm(0x2dbe258)==imm(0x2adf813)==56, 'map')
    require(disp(0x2adfd54)==disp(0x2add4cf)==8 and disp(0x2add355)==disp(0x2add546)==208,
            'comparison operands')
    cases = list(rows(im,code))
    witnesses = controls(im,code)
    raw = ('\n'.join(cases)+'\n').encode()
    record = dict(target_sha256=SHA256, capstone=cs.__version__, fdes=fdes, timers=timers,
                  cases_sha256=digest(raw), outcomes=dict(Counter(c.split()[-1] for c in cases)),
                  branch_controls=witnesses, edges={hex(pc):hex(v) for pc,v in EDGES.items()},
                  jumps=[[hex(a),i,hex(v)] for (a,i),v in JUMPS.items()], jump_controls=len(JUMPS)*4,
                  slots={hex(k):hex(v) for k,v in SLOTS.items()}, labels={hex(k):v for k,v in LABELS.items()},
                  instructions={hex(pc):[code[pc].bytes.hex(),code[pc].mnemonic+' '+code[pc].op_str]
                                for pc in sorted(selected)})
    return record,raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('checks', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.checks[0].resolve()!=args.checks[1].resolve(), 'separate builds')
    proof, raw = inspect(load_image())
    print(SHA256, {k:len(proof[k]) for k in ('fdes','edges','instructions','slots','jumps','branch_controls')},flush=True)
    print(proof['outcomes'],flush=True)
    for test in args.checks:
        subprocess.run([str(test.resolve())], input=raw, check=True)
    dest = HERE / 'records.json'
    expected = json.dumps(proof,indent=2)+'\n'
    if args.write:
        dest.write_text(expected)
    require(dest.read_text()==expected,'evidence drift')

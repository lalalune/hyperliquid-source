"""RE-012, static outbound candidate search in the node #115 NV stream future."""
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
import live

# Both endpoints are included instruction addresses. Decode each containing
# FDE in full before taking any excerpts. Distinguish target and operand slot.
SPANS = [
    (0x5656a31, 0x5656b8c), (0x5aa85ae, 0x5aa863e),
    (0x5a8511a, 0x5a8512c), (0x5a84ac8, 0x5a84afa), (0x5a84b4c, 0x5a84ba9),
    (0x5a84c60, 0x5a84c83), (0x5a84c95, 0x5a84d99), (0x5a84dcd, 0x5a84f70),
    (0x5ba1c95, 0x5ba1cc5), (0x5ba1d70, 0x5ba1db2),
    (0x5a852e0, 0x5a85316), (0x5a85452, 0x5a85467), (0x5a854b2, 0x5a854ea),
    (0x5646096, 0x564613a), (0x5646162, 0x5646185),
    (0x5a8a35b, 0x5a8a371), (0x5a8a3a0, 0x5a8a3f4), (0x5a8a4b9, 0x5a8a4d8),
    (0x5a85648, 0x5a856e2), (0x5a8578b, 0x5a85794), (0x5a8587d, 0x5a858d5),
    (0x5a64ada, 0x5a64b35), (0x5a64bd6, 0x5a64c40),
    (0x5a85c06, 0x5a85c58), (0x5a85cce, 0x5a85cf0), (0x5a85d1f, 0x5a85d40),
    (0x5a8607c, 0x5a86089), (0x5a85994, 0x5a85a3e), (0x5a85b05, 0x5a85b4d),
    (0x5a6a668, 0x5a6a6d0), (0x5a85d62, 0x5a85d8b), (0x5a863bc, 0x5a86412),
    (0x5a86625, 0x5a8671f), (0x5acbb4e, 0x5acbb76), (0x5acbba0, 0x5acbbb6),
    (0x5acbbe4, 0x5acbbfd), (0x5acbcc0, 0x5acbcd5), (0x5acbcf0, 0x5acbd0c),
    (0x5acbd3f, 0x5acbd6b), (0x57bb96e, 0x57bb9a3), (0x57bbac7, 0x57bbae1),
    (0x57bbd00, 0x57bbd1b), (0x5a869dd, 0x5a86a35), (0x5a86a73, 0x5a86a77),
    (0x5a2f773, 0x5a2f7db), (0x5a2f854, 0x5a2f895), (0x5a2f8bd, 0x5a2f8f0),
]
EDGES = {
    0x5656acc: 0x92a793, 0x5656ae8: 0x92a7a4, 0x5656b13: 0x92a7b1,
    0x5656b2b: 0x92a7be, 0x5656b75: 0x92a7e2, 0x5aa85c5: 0x93be77,
    0x5aa85e1: 0x93be82, 0x5aa8607: 0x93be8b, 0x5aa8623: 0x93be9a,
    0x5a85126: 0x5a84ac8, 0x5a8512c: 0x5a84b4c, 0x5a84adf: 0x64aaee0,
    0x5a84ae9: 0x57d2f80, 0x5a84b62: 0x5a84c60, 0x5a84ba9: 0x5a84c60,
    0x5a84d0a: 0x5213c30, 0x5a84f40: 0x5ba1c90, 0x5a84f70: 0x5a85306,
    0x5a85309: 0x5646050, 0x5a85316: 0x5a854b2, 0x5a853ae: 0x93ad58,
    0x5a85458: 0x5a852e0, 0x5a85467: 0x5a852e0, 0x5a85301: 0x57bb960,
    0x564609e: 0x5646150, 0x56460ee: 0x5a8a350, 0x564613a: 0x56460d0,
    0x5646162: 0x64b0d08, 0x5646169: 0x457ee0, 0x5646172: 0x457860,
    0x5646179: 0x64b0d20, 0x5a8a371: 0x5a8a3a0, 0x5a8a3ea: 0x5a8a4d4,
    0x5a8a3f4: 0x5a8a3d0, 0x5a8a4b3: 0x64e0988, 0x5a856d1: 0x5a64aa0,
    0x5a64ade: 0x939598, 0x5a64b2d: 0x4593d0, 0x5a64bd6: 0x459718,
    0x5a64c00: 0x93ad04, 0x5a85794: 0x5a85b52, 0x5a858aa: 0x5aa85a0,
    0x5a858d5: 0x445dce, 0x5a85c22: 0x5a85d90, 0x5a85c49: 0x93ad21,
    0x5a85cce: 0x64b86d8, 0x5a85ce2: 0x64e0b18, 0x5a85cf0: 0x5a8607c,
    0x5a86089: 0x5a85994, 0x5a85d2a: 0x5a85994, 0x5a85d40: 0x5a85994,
    0x5a859c5: 0x5a869dd, 0x5a85a2c: 0x5a6a640, 0x5a6a66f: 0x939680,
    0x5a6a6a4: 0x93af2a, 0x5a85b36: 0x5a85d45, 0x5a85d6d: 0x93af0c,
    0x5a85d62: 0x93af1a, 0x5a863c0: 0x5a86417, 0x5a863f2: 0x5a86625,
    0x5a8661b: 0x5a4b050, 0x5a86620: 0x5a869dd, 0x5a866e9: 0x5acbae0,
    0x5acbb63: 0x5135900, 0x5acbcc3: 0x5135900, 0x5a8671f: 0x57bb960,
    0x5a867b0: 0x93ad45, 0x5a869f2: 0x4536e0, 0x5a86a00: 0x4593d0,
    0x5a86a25: 0x5a2f760, 0x5a86a77: 0x5a85306, 0x5a2f777: 0x938f64,
    0x5a2f8e4: 0x64b81a8, 0x5a2f8f0: 0x64e13a0,
}
SLOTS = {0x64e13a0: 0x5cf2150, 0x64e0b18: 0x150b310, 0x64e0988: 0x5bb9850}
TAGS = {0x939598: 0x5a64af3, 0x938f64: 0x5a2f787, 0x939680: 0x5a6a684}
LOCATIONS = {
    0x64aaee0: ('node/src/gossip_config.rs', 103, 32),
    0x64b86d8: ('node/src/gossip_config.rs', 228, 21),
    0x64b81a8: ('base/src/lu.rs', 75, 5),
    0x64b0d08: ('library/alloc/src/collections/vec_deque/mod.rs', 971, 9),
    0x64b0d20: ('library/alloc/src/collections/vec_deque/mod.rs', 972, 9),
}
LITERALS = {
    0x92a793: 'GossipConfigInnerroot_node_ipstry_new_peerschainreserved_peer_ipsn_gossip_peerssplit_client_blocks',
    0x93be77: 'TcpGreetingsend_abcibroadcast_groupid',
    0x93ad04: 'gossip_server_connect_to_peercandidate peer inconsistent greetingnew candidate peers',
    0x93ad58: 'failed to find a peer to connect to, retrying from initial list',
    0x93af0c: 'incorrect rpc response variantgossip_rpc_request',
    0x457ee0: 'assertion failed: i < self.len()', 0x457860: 'assertion failed: j < self.len()',
}
CHECKS = {
    0x5a84ef1: '4088bba4020000', 0x5a84ef8: '4088b3a5020000', 0x5a84f1c: '8883a6020000',
    0x5a84f26: '8883a7020000', 0x5a854df: '48ffc8', 0x5a854e7: '8b048a',
    0x5a859be: '80bba602000001', 0x5a859fd: '48c783c002000001000000',
    0x5a85c06: '4983fe02', 0x5a85b32: '4983fe04',
    0x5a8a3a4: '490fbdcd', 0x5a8a3a8: 'f7d1', 0x5a8a3ad: '48d3e5',
    0x5a8a3b0: '48ffcd', 0x5a8a3e4: '49f7e5', 0x5a8a3e7: '4839c5',
    0x5a8a3ea: '0f83e4000000', 0x5a8a4d8: '4801d0', 0x56460d0: '49ffcd',
    0x56460dc: '4c896c2418', 0x564612b: '428934ba', 0x564612f: '41890c86',
    0x5646136: '4983fd01', 0x564613a: '7794', 0x5acbbaf: '807a1000',
    0x5acbcd1: '807a0801', 0x5acbd05: '807a1000', 0x57bbd1b: '4c897318',
    0x5a86a77: 'e98ae8ffff',
}


SPANS.extend(live.SPANS)
EDGES.update(live.EDGES)
CHECKS.update(live.CHECKS)
SLOTS[0x64e7790] = 0x477f8c0
TAGS.update({0x93962c: 0x5a64f60, 0x93a02c: 0x5ab43d4})


def compiled(path):
    functions = [(body, relocations) for names, body, relocations in object_functions(path.read_bytes())
                 if any('NvStreamCandidates3new17h' in name for name in names)]
    require(len(functions) == 1, 'expected a single constructor')
    return functions[0]


def examples():
    # Static arithmetic projection of the verified BSR/NOT/SHL/DEC,
    # MUL/CMP/JAE sequence, followed by the two four-byte exchange stores.
    records = []
    for count, words, result in [
        (3, [1 << 62, 1 << 63, 1 << 62, 1 << 63], [0, 2, 1]),
        (2, [0], [1, 0]), (1, [], [0]),
        (3, [0xaaaaaaaaaaaaaaab, 1 << 63], [0, 1, 2]),
        (4, [0, 0, 0], [1, 2, 3, 0]),
    ]:
        queue = list(range(count))
        draws = iter(words)
        trace = []
        for index in reversed(range(1, count)):
            span = index + 1
            shift = (~(span.bit_length() - 1)) & 63
            rbp = (span << shift) - 1
            while True:
                rax = next(draws)
                high, low = divmod(rax * span, 1 << 64)
                trace.append([span, hex(rax), hex(rbp), hex(low), high, rbp >= low])
                if rbp >= low:
                    queue[index], queue[high] = queue[high], queue[index]
                    break
        require(queue == result and next(draws, None) is None, 'sample replay')
        records.append(dict(count=count, draws=trace, shuffled=queue))
    return records


def inspect(im):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True

    def read(pc, size):
        i = im.offset(pc)
        return im.blob[i:i + size]

    fdes, code, selected = {}, {}, set()
    hosts = {im.fde(pc)[0] for pc in EDGES} | {im.fde(pc)[0] for pc, _ in SPANS}
    hosts.update((0x57d2f80, 0x5213c30, 0x5135900, 0x5cf2150, 0x477f8c0, 0x5860f30, 0x582b520))
    for start in sorted(hosts):
        _, end = im.exact_fde(start)
        raw = read(start, end - start)
        decoded = list(decoder.disasm(raw, start))
        require(sum(i.size for i in decoded) == len(raw), f'FDE decode {start:#x}')
        fdes[hex(start)] = dict(end=hex(end), offset=im.offset(start), sha256=digest(raw))
        code.update({i.address: i for i in decoded})
    for start, last in SPANS:
        require(start in code and last in code and im.fde(start) == im.fde(last), f'span {start:#x}')
        selected.update(pc for pc in code if start <= pc <= last)
    for pc, target in EDGES.items():
        ins = code[pc]
        dst = pc + ins.size + ins.disp if 'rip' in ins.op_str else ins.operands[-1].imm
        require(dst == target, f'edge {pc:#x}')
        selected.add(pc)
    slots = im.relative()
    for pc, target in SLOTS.items():
        require(slots[pc] == target, f'relocation {pc:#x}')
    for pc, expected in LOCATIONS.items():
        require(im.location(pc, slots) == expected, f'location {pc:#x}')
    for pc, target in TAGS.items():
        require(pc + struct.unpack('<i', read(pc, 4))[0] == target and target in code, 'entry jump')
    for pc, label in LITERALS.items():
        require(read(pc, len(label)) == label.encode(), 'label ' + label)
    times = [struct.unpack('<d', read(pc, 8))[0] for pc in (0x4536e0, 0x4536e8, 0x4593d0, 0x459718)]
    require(times == [5., 5., 5., 60.], 'delay scalars')

    controls = 0
    for pc, expected in CHECKS.items():
        raw = code[pc].bytes
        selected.add(pc)
        require(raw.hex() == expected, f'instruction {pc:#x}')
        for index in range(len(raw)):
            mutant = bytearray(raw)
            mutant[index] ^= 1
            require(mutant.hex() != expected, 'undetected local control')
            controls += 1

    def addresses(mapping):
        return {hex(pc): hex(dst) for pc, dst in mapping.items()}

    return dict(handshake=live.dispatch(read, code), target=SHA256, capstone=cs.__version__, fdes=fdes, controls=controls, seconds=times,
                edges=addresses(EDGES), relative=addresses(SLOTS), initial_jumps=addresses(TAGS),
                locations={hex(pc): value for pc, value in LOCATIONS.items()},
                labels={hex(pc): value for pc, value in LITERALS.items()}, shuffle=examples(),
                instructions={hex(pc): [code[pc].bytes.hex(), code[pc].mnemonic + ' ' + code[pc].op_str]
                              for pc in sorted(selected)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('objects', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    proof = inspect(load_image())
    require(not args.objects[0].samefile(args.objects[1]), 'provide distinct objects')
    left, right = map(compiled, args.objects)
    require(left == right, 'compiler outputs differ')
    body, relocations = left
    proof['constructor'] = dict(source_bytes=len(body), source_sha256=digest(body),
                                source_relocations=relocations, source_hex=body.hex(),
                                target_function=None, normalization=None)
    text = json.dumps(proof, indent=2, sort_keys=True) + '\n'
    file = HERE / 'records.json'
    if args.write:
        file.write_text(text)
    require(file.read_text() == text, 'stale records')
    print(SHA256, {key: len(proof[key]) for key in ('fdes', 'instructions', 'edges', 'relative', 'shuffle')})
    print(proof['controls'], 'local byte controls, constructor agrees between two builds, bytes', len(body))


if __name__ == '__main__':
    main()

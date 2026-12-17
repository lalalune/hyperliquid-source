"""NV live handshake through the two #115 six-way signed dispatches."""
import struct

from byte_progress import require

SPANS = [
    (0x5a64ac0, 0x5a64ad0), (0x5a64c49, 0x5a64c79), (0x5a64cbd, 0x5a64cd2),
    (0x5a64e07, 0x5a64e23), (0x5a64e9b, 0x5a64ec4), (0x5a64f31, 0x5a64f8e),
    (0x5a66887, 0x5a668d8), (0x5a66b4c, 0x5a66c50), (0x5a66d03, 0x5a66d55),
    (0x5ab43c0, 0x5ab43f5), (0x5ab4819, 0x5ab482a), (0x5ab4a56, 0x5ab4a6a),
    (0x5ab4bf7, 0x5ab4c10), (0x5ab57a7, 0x5ab57d5),
    (0x5860ce1, 0x5860d37), (0x5860d83, 0x5860d90),
    (0x4e483e1, 0x4e483e6), (0x4e48476, 0x4e484e6),
    (0x5821ab1, 0x5821c08), (0x5821c4a, 0x5821c5e), (0x5821cc1, 0x5821d0b),
    (0x5821d4b, 0x5821dd9), (0x5821ecc, 0x5821ed4),
    (0x5a66d91, 0x5a66e0d), (0x5a67876, 0x5a6789b), (0x5a679f7, 0x5a67a54),
    (0x5a67a58, 0x5a67a98), (0x5a670bc, 0x5a67108), (0x5a67166, 0x5a671a1),
    (0x5a67202, 0x5a672a9), (0x5a67456, 0x5a675dd), (0x5a67684, 0x5a67801),
    (0x5a67a9d, 0x5a67c5d), (0x5a6831b, 0x5a6834c), (0x5a683cf, 0x5a6841e),
    (0x5a68450, 0x5a68561), (0x564a71e, 0x564a73f),
    (0x564a9cc, 0x564a9de), (0x564aa42, 0x564aa54), (0x564a94a, 0x564a95c),
    (0x564ab82, 0x564ab94), (0x564a846, 0x564a858),
]
EDGES = {
    0x5a64f50: 0x93962c, 0x5a6688e: 0x93aba5, 0x5a668d8: 0x5860f30,
    0x5a66b74: 0x93abc2, 0x5a66c2e: 0x5ab4390, 0x5a66d32: 0x5860cd0,
    0x5ab43c4: 0x93a02c, 0x5ab4c02: 0x5ab4d9d, 0x5ab57d5: 0x64e7790,
    0x5860d25: 0x4e483d0, 0x4e483e6: 0x4e48476, 0x4e484a1: 0x5821aa0,
    0x5821ae8: 0x5821150, 0x5821b06: 0x5821d27, 0x5821b0c: 0x935bfc,
    0x5821b26: 0x5821250, 0x5821dd9: 0x582b520,
    0x5a66d55: 0x5a66d91, 0x5a66e0d: 0x5a67876, 0x5a67978: 0x437acf,
    0x5a67a58: 0x5a6706d, 0x5a67a98: 0x5a670c2, 0x5a67108: 0x5a67166,
    0x5a672a9: 0x5a67463, 0x5a675c8: 0x939668, 0x5a67801: 0x5a67a9d,
    0x5a67aac: 0x5a6831b, 0x5a67ab6: 0x5a67bc4, 0x5a67ac0: 0x5a67bc4,
    0x5a67acd: 0x5a67bc4, 0x5a67bb6: 0x5a67bd6, 0x5a67bbd: 0x5a67bc4,
    0x5a67c5d: 0x5a684d9, 0x5a6841e: 0x5a68450, 0x564a731: 0x9287d4,
    0x564a9d7: 0x459a98, 0x564aa4d: 0x92a97b, 0x564a955: 0x92a986,
    0x564ab8d: 0x92a993, 0x564a851: 0x92a9a5,
}
CHECKS = {
    0x5a66b66: 'bf00286bee', 0x5a66b6b: 'bae8030000', 0x5a66b70: '480f45d7',
    0x5ab4c02: '0f8395010000', 0x5821ab7: '48bd0400000000000080',
    0x5821b02: '4983fd05', 0x5821b7a: '4883c5fe', 0x5821b83: '4883c5fd',
    0x5821bfd: '4883c5fc', 0x5821c55: '48ffcd', 0x5821ed1: '4889d5',
    0x5a675b5: '4801c1', 0x5a675b8: '48ffc1', 0x5a675bb: '48c1f83f',
    0x5a675bf: '4821c8', 0x5a677f5: '4180fc01', 0x5a67801: '0f8596020000',
    0x5a67a9d: 'c644242037', 0x5a67ab1: 'c644242033', 0x5a67abb: 'c644242036',
    0x5a67ac5: 'c644242037', 0x5a67acd: '0f85f1000000', 0x5a67bb8: 'c644242037',
    0x5a67bbf: 'c644242035', 0x5a68561: '884108',
}


def dispatch(read, code):
    def immediate(pc):
        return code[pc].operands[-1].imm

    def signed(base, index):
        return base + struct.unpack('<i', read(base + 4 * index, 4))[0]

    # Coordinate of the flag through 4e0-byte copies and a 70-byte wrapper.
    offset = code[0x5a64c24].operands[0].mem.disp
    for src_pc, dst_pc, length_pc in [
        (0x5a64c66, 0x5a64c6a, 0x5a64c71), (0x5a64c6a, 0x5a64cbd, 0x5a64cc5),
        (0x5a64e0f, 0x5a64e07, 0x5a64e1e), (0x5a64ea3, 0x5a64e9b, 0x5a64eab),
        (0x5a64e9b, 0x5a64eb5, 0x5a64ebc),
    ]:
        src, dst = [code[p].operands[1].mem.disp for p in (src_pc, dst_pc)]
        require(0 <= offset - src < immediate(length_pc), 'flag outside copy')
        offset += dst - src
    require(offset == code[0x5a64f68].operands[1].mem.disp == 0xc0f, 'copied flag')
    require(code[0x5a64f70].operands[0].mem.disp == code[0x5a66b53].operands[1].mem.disp == 0xc08,
            'receive mode')
    for addr, text in ((0x93aba5, b'abci_stream send tcp greeting'), (0x93abc2, b'abci_stream recv greeting')):
        require(read(addr, len(text)) == text, 'greeting labels')
    wire = [0x5821b1c, 0x5821b8c, 0x5821b83, 0x5821b7a, 0x5821c55, 0x5821c58]
    outcomes = ['PeerInconsistentGreeting', 'PeerInconsistentGreeting', 'PeerNoQuorumL1Hash',
                'retain stream', 'PeerFull', 'PeerRateLimit']
    mask = (1 << 64) - 1
    marker = immediate(0x5821ab7) & mask
    tag_base = immediate(0x564a721)
    rows = []
    for tag, start in enumerate(wire):
        require(signed(0x935bfc, tag) == start, 'decode table')
        if tag == 0:
            # The first field is the vector capacity. A valid length in
            # the selected live request is nonnegative, including zero.
            raw = 0
        elif tag < 4:
            raw = marker + immediate(0x5821bfd if tag == 1 else start)
        else:
            raw = marker - int(code[start].mnemonic == 'dec')
        index = ((raw + (immediate(0x5a675ab) & mask) + 1) & mask) if raw >> 63 else 0
        require(index == tag, 'niche to connector index')
        case = signed(0x939668, index)
        require(case in code, 'invalid connector dispatch')
        if tag == 3:
            require(case == 0x5a67ac5 and code[0x5a67aca].op_str == 'r12b, r12b'
                    and code[0x5a67ae0].op_str == 'r15, qword ptr [rsp + 0xc28]', 'stream arm')
            error, outcome = None, 'retain stream'
        else:
            if tag == 0:
                require(case == 0x5a675dd, 'state arm')
            error = immediate(0x5a67a9d if tag == 0 else case)
            debug = signed(0x9287d4, error - tag_base)
            # These unit arms contain three loads followed by pointer and length.
            label = EDGES[debug + 11]
            outcome = read(label, immediate(debug + 18)).decode('ascii')
        require(outcome == outcomes[tag], 'wrong wire response')
        rows.append(dict(tag=tag, decoder=hex(start), example_raw=hex(raw), case=hex(case),
                         node_error=error, live=outcome))
    return dict(live_limit=immediate(0x5a66b6b), state_limit=immediate(0x5a66b66), responses=rows)

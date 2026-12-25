"""Cross-check the stream stride against seven parents and their exception tables."""
import struct

from abci_greeting_115 import parse_lsda
from byte_progress import digest, require

# Pairs from RE-001-node115-copy-followup (0xQueenQ, #16276).
PAIRS = {
    0x16E6F60: 0x16E71A0, 0x1C5DCE0: 0x1C5F970, 0x26B1800: 0x26B5490,
    0x34AC9D0: 0x34AE830, 0x36DC870: 0x36E0740, 0x475CBF0: 0x475CCD0,
    0x47637B0: 0x4763890,
}

# Protected start, exclusive end, landing pad and action. Offsets are FDE-relative.
SITES = {
    144: [[85,90,112,0], [90,122,None,0], [122,130,138,1], [130,144,None,0]],
    369: [[38,75,285,0], [81,93,219,0], [167,176,254,0], [176,292,None,0],
          [292,297,363,1], [341,349,357,1], [349,369,None,0]],
    103: [[19,27,63,0], [27,103,None,0]],
    79: [[7,13,48,0], [13,79,None,0]],
    442: [[0,155,None,0], [155,160,404,0], [160,344,None,0], [344,363,414,0],
          [363,417,None,0], [417,428,436,1], [428,442,None,0]],
    482: [[0,185,None,0], [185,193,444,0], [193,384,None,0], [384,403,454,0],
          [403,457,None,0], [457,468,476,1], [468,482,None,0]],
}


def regions(start, entries):
    return [[s["start"]-start, s["end"]-start, s["landing"] and s["landing"]-start,
             s["action"]] for s in entries]


def check_sites(size, entries):
    require(entries == SITES[size], f"cleanup regions for size {size}")


def paired(im, secs, fdes):
    records = {}

    def body(addr, lengths):
        start, end = im.exact_fde(addr)
        require(end-start in lengths and fdes[addr]["end"] == end, f"extent {addr:#x}")
        off = im.offset(addr)
        raw = bytes(im.blob[off:off+end-start])
        entries = regions(addr, parse_lsda(im.blob, secs, fdes[addr]))
        check_sites(len(raw), entries)
        records[addr] = dict(start=start, end=end, lsda=fdes[addr]["lsda"], sites=entries,
                             sha256=digest(raw))
        return raw

    def edge(start, raw, at, opcode=b"\xe8"):
        field = at+len(opcode)
        require(raw[at:field] == opcode, f"transfer {start+at:#x}")
        return start+field+4+struct.unpack_from("<i", raw, field)[0]

    for parent, stream in PAIRS.items():
        p = body(parent, (144,))
        require(p[78:85] == bytes.fromhex("488dbb98000000") and
                p[90:100] == p[115:125] == bytes.fromhex("4881c3480100004889df")
                and p[112:115] == bytes.fromhex("4989c6")
                and p[130:133] == bytes.fromhex("4c89f7"), "receiver or exception handoff")
        require(edge(parent, p, 85) == edge(parent, p, 107, b"\xe9") ==
                edge(parent, p, 125) == stream and edge(parent, p, 133) == 0x63F0A50
                and edge(parent, p, 138, b"\xff\x15") == 0x64DF4C0, "parent exits")
        s = body(stream, (369,))
        writer, buffer, token = (edge(stream, s, at) for at in (88, 292, 344))
        body(writer, (442, 482))
        require(edge(buffer, body(buffer, (103,)), 22) == writer, "shared writer")
        require(edge(token, body(token, (79,)), 7, b"\xff\x15") ==
                edge(stream, s, 170, b"\xff\x15") == 0x64E10A0, "shared unregister")
        records[stream].update(parent=parent, writer=writer, buffer=buffer, registration=token)
    require(len(records) == 32, "distinct cleanup functions")
    return list(records.values())

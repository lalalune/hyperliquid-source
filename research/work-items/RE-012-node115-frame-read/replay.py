"""RE-012. Recheck both #115 read polls and the RPC response path without running them."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable, summarize

READ, LISTENER = 0x5ab4390, 0x2b788e0
INNER, TRANSFER, MEASURE, TIMEOUT = 0x5a45960, 0x5a46730, 0x5a46b70, 0x5a3fbc0
HEADER, HEADER_TIME, BODY, BODY_TIME = 0x5a47120, 0x5a47790, 0x5a462f0, 0x5a466a0
LH, LHT, LB, LBT = 0x2aaa0e0, 0x2aaa730, 0x2aa8ca0, 0x2aa91e0
TIMER, LTIMER, SLEEP, PROGRAM = 0x5a52490, 0x2abc7e0, 0x5a423a0, 0x15689d0
FREE, UNWIND, ABORT, A, B = 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x64dfdc8, 0x64dfdb8
FMT, LFMT, NUMBER, LNUMBER = 0x582a1a0, 0x2600090, 0x5615db0, 0x24a6610
BINDINGS = {
    FMT: [NUMBER, 0x64b0ec0, 0x43b857, 0x64df6f0, 0x9365e2],
    LFMT: [LNUMBER, 0x6433888, 0x43b857, 0x64df6f0, 0x5f2605],
    INNER: [HEADER, BODY, FREE, FREE, TIMEOUT, FREE, FREE, UNWIND],
    TRANSFER: [HEADER, HEADER, TIMEOUT, BODY, FREE, BODY, FREE, FREE, UNWIND, UNWIND],
    MEASURE: [TIMEOUT, HEADER, BODY, FREE, FREE, UNWIND, UNWIND],
    TIMEOUT: [HEADER, A, BODY, FREE, B, TIMER, FREE, SLEEP, ABORT, TIMER, UNWIND, ABORT],
}
for child in (HEADER, HEADER_TIME, BODY, BODY_TIME, LH, LHT, LB, LBT):
    timer = TIMER if child in (HEADER, HEADER_TIME, BODY, BODY_TIME) else LTIMER
    BINDINGS[child] = [A, B, timer, timer, ABORT, UNWIND]

INDIRECT = {
    A: ('9drop_slow', 0x5ce8da0), B: ('9drop_slow', 0x5ce86d0), FREE: ('_rjem_sdallocx', 0x635de30),
    ABORT: ('panic_in_cleanup', 0x1680cab), 0x64df6f0: ('3fmt5write', 0x1680500),
    0x64dfa00: ('12pad_integral', 0x167e9d0),
}
TABLES = {
    0x64b0ec0: [0x14cd3b0, 0x57d66c0, 0x57d6880],
    0x6433888: [0x14cd3b0, 0x25f79f0, 0x25f7d20],
}
LITERALS = {
    0x43b857: b'\xc0\0', 0x9365e2: b'[...]', 0x5f2605: b'[...]',
    0x46ea12: ''.join(f'{n:02}' for n in range(100)).encode(),
    0x455d40: b'0123456789abcdef', 0x450b60: b'0123456789ABCDEF', 0x4790cd: b'0x',
}
CALLS = {
    READ: [0x59f8520], LISTENER: [0x2af8c57, 0x2b79eb1],
    0x5860e10: [0x59f8f34], 0x4e48760: [0x5860e5c], 0x5ab25f0: [0x59f8fea],
    INNER: [0x59f8737, 0x59f9440, 0x59f96c0],
    TRANSFER: [0x59f9693], MEASURE: [0x59f9681], TIMEOUT: [0x5a45a1f],
    HEADER: [0x5ab4be9, 0x5ab5084], HEADER_TIME: [0x5ab5072],
    BODY: [0x5ab5531, 0x5ab5b0c], BODY_TIME: [0x5ab5b00],
    LH: [0x2b79029, 0x2b79400], LHT: [0x2b793ee],
    LB: [0x2b7982a, 0x2b79ded], LBT: [0x2b79de1],
    0x5ab3a50: [0x5ab4746, 0x5ab4a42, 0x5ab53f8],
    0x2b780d0: [0x2b78c42, 0x2b78ec4], 0x2b698f0: [0x2b7971a],
    0x5ce94c0: [0x5ab4ab6, 0x5ab5421, 0x2b78eec],
    0x5aa9050: [0x5ab4b7f, 0x5ab54c7], 0x2b41590: [0x2b78fb9, 0x2b797bd],
    0x150b310: [0x5ab4cec, 0x2b79121], 0x141e3a0: [0x5ab4d69, 0x2b79189],
    0x4ece230: [0x5ab4d90], 0x2a02000: [0x2b791b9],
    0x1629690: [0x5ab5572, 0x2b7986b], 0x5c9b830: [0x5ab56b8, 0x2b799ba],
    0x477f8c0: [0x5ab57d5, 0x2b79ace], 0x47855c0: [0x5ab594e, 0x2b79c3b],
    0x5c9a260: [0x15689e4], 0x5cab560: [0x1568a57], 0x16815e0: [0x1568a77],
}
REFS = {
    0x93c5a2: [0x5ab43ff], 0x606ecc: [0x2b7894f], 0x4597a8: [0x5ab443f, 0x2b78994],
    0x93c5de: [0x5ab5741], 0x606f08: [0x2b79a3d], 0x459b70: [0x5ab5795, 0x2b79a91],
    0x4326d0: [0x5ab4b70, 0x5ab54b8, 0x2b78fad, 0x2b797a9],
    0x64e0178: [0x5ab4b61, 0x5ab54a9, 0x2b78fa1, 0x2b7979a],
    0x93c5ab: [0x5ab4c31], 0x606ed5: [0x2b79072], 0x445e7d: [0x5ab4cce, 0x2b79106],
    0x93c5c4: [0x5ab4cf2], 0x606eee: [0x2b79127], 0x449e2b: [0x5ab4d52, 0x2b79175],
    FMT: [0x5ab4ca7], LFMT: [0x2b790e2], 0x5829ba0: [0x5ab4c8b], 0x2600690: [0x2b790cc],
    0x582a220: [0x5ab4c6c, 0x5ab569a], 0x2600610: [0x2b790b3],
    0x44e70c: [0x5ab563a, 0x2b7993c], 0x43460d: [0x5ab56a9, 0x2b799ab],
    0x605523: [0x2b798ad], 0x93a6a3: [0x5ab55b7], 0x4ee55d0: [0x5ab5666], 0x64f0190: [0x5ab59a6, 0x2b79c93],
    0x64bb110: [0x5ab4cd5], 0x644afc0: [0x2b7910d],
}
SPANS = {
    0x5ab43d4: 'c6434900488b0b488b432048894328660f104310660f11433048894b40807b08000f84fe020000',
    0x5ab4bfe: '4c3973280f8395010000',
    0x5ab4d9d: '4080fd010f944350',
    0x5ab5536: '4d85f60f85bf020000488b43784803838000000048c7c7ffffffff480f43f8480f43f848897b784881ff00093d000f8283010000',
    0x5ab56ed: '488b43584829f80f86ad000000483d00093d00b900093d00480f42c848898b800000004801f948c7c6ffffffff480f43f1480f43f1488b53704839d60f874d020000',
    0x2b78924: 'c6434900488b0b488b432048894328660f104310660f11433048894b40807b08000f84db020000',
    0x2b7903f: '4c3973280f837d010000',
    0x2b791c6: '4080fd010f944350',
    0x2b7982f: '4d85f60f85b9020000488b43784803838000000048c7c7ffffffff480f43f8480f43f848897b784881ff00093d000f8286010000',
    0x2b799e9: '488b43584829f80f86ad000000483d00093d00b900093d00480f42c848898b800000004801f948c7c6ffffffff480f43f1480f43f1488b53704839d60f873e020000',
    0x2af9449: '48899b580100004088ab600100004889836801000048898b7001000048c78378010000c0d8a700c683a001000000',
    0x59f7feb: '49c785f81d0000005a620248b9000000000000184049898d001e0000',
    0x59f801a: '6641c785e02500000001b101',
    0x59f8035: '498b95f81d000049899590250000f2410f118598250000498985c8250000',
    0x59f805f: '41c685d12500000041888dd2250000',
    0x59f807a: '498985a0250000498995a825000041888dd0250000',
    0x59f8163: '0f1080a00000004889842420060000c68424280600000048899424400600000f11842430060000c684246806000000',
    0x59f820a: 'ba38020000',
    0x59f8ef4: '498b85a0250000498b8da8250000450fb685d02500004c8b88a0000000488b80a800000048890424488dbc24600100004c89f6488b9424880000004c89742438',
    0x5860e1e: '4489c54989d44989f54889fb48894c2420',
    0x5860e3f: '4c892c244c89642408488d4424204889442410488d7c24484889e689ea',
    0x4e48774: '85d20f848b000000',
    0x5c9a26f: '48b873656c662f65786548898566feffff48b82f70726f632f736548898560feffffc6856efeffff00',
    0x1568a5d: '807c24400941bc010000007519',
    0x1568a7d: '803c24007433',
}


def observe(im):
    rel = im.relative()
    out = dict(calls=[], spans=[], references=[], literals={}, locations=[])
    for dest, sites in CALLS.items():
        for pc in sites:
            code = im.read(pc, 6)
            if code[0] == 0xe8:
                code = code[:5]
                operand = target = displacement(pc, code, 1)
            else:
                require(code[:2] == b'\xff\x15', f'call at {pc:#x}')
                operand = displacement(pc, code, 2)
                target = rel[operand]
            require(target == dest, f'call at {pc:#x} to {target:#x}')
            out['calls'].append(dict(site=pc, caller=im.fde(pc), instruction=code.hex(),
                                     operand=operand, destination=im.exact_fde(dest)))
    for pc, data in SPANS.items():
        require(im.read(pc, len(data)//2) == bytes.fromhex(data), f'span at {pc:#x}')
        out['spans'].append(dict(site=pc, caller=im.fde(pc), instructions=data))
    for dest, sites in REFS.items():
        for pc in sites:
            code = im.read(pc, 8 if dest in (0x4597a8, 0x459b70) else 7)
            require(displacement(pc, code, len(code)-4) == dest, f'reference at {pc:#x}')
            out['references'].append(dict(site=pc, instruction=code.hex(), destination=dest))
    for slot, target in [(0x64e0178, 0x5ce9840), (0x64f0190, PROGRAM)]:
        require(rel[slot] == target, 'elapsed or name initializer')
    out['slots'] = {hex(i): rel[i] for i in (0x64e0178, 0x64f0190)}
    for slot, suffix, line, column in [
            (0x64bb0f8, 'tcp/read.rs', 24, 77), (0x644afa8, 'tcp/read.rs', 24, 77),
            (0x64bb110, 'tcp/read.rs', 35, 13), (0x644afc0, 'tcp/read.rs', 35, 13),
            (0x64bb128, 'tcp/read.rs', 51, 47), (0x644afd8, 'tcp/read.rs', 51, 47),
            (0x64b8148, 'base/src/lu.rs', 35, 15), (0x64b81f0, 'base/src/lu.rs', 16, 16),
            (0x64b8160, 'base/src/lu.rs', 33, 16)]:
        path, l, c = im.location(slot, rel)
        require(path.endswith(suffix) and (l, c) == (line, column), 'source coordinate')
        out['locations'].append(dict(slot=slot, path=path, line=l, column=c))
    labels = b'tcp_bytestcp read bytes over limittcp::read_bytes over limittcp_read_exact'
    for addr, data in [
            (0x93c5a2, labels), (0x606ecc, labels), (0x4597a8, struct.pack('<d', 40.0)),
            (0x459b70, struct.pack('<d', 20.0)), (0x4326d0, b'\x0clu::timeout \xc0\x02: \xc0\0'),
            (0x445e7d, b'\xc0\x0b @@ [desc: \xc0\x0a] @ [len: \xc0\x0e] @ [max_len: \xc0\x01]\0'),
            (0x449e2b, b'\xc0\x0a @@ [len: \xc0\x0e] @ [max_len: \xc0\x01]\0'),
            (0x93a6a3, b'%Y-%m-%dT%H:%M:%S%.3fZ'), (0x605523, b'%Y-%m-%dT%H:%M:%S%.3fZ'),
            (0x44e70c, b'\x12reading bytes for \xc0\x02: \xc0\x01/\xc0\0'),
            (0x43460d, b'\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0')]:
        require(im.read(addr, len(data)) == data, f'literal at {addr:#x}')
        out['literals'][hex(addr)] = data.hex()
    return out


def root(u, fragment):
    n, = (n for n in u.all if n.startswith('_ZN') and fragment in n and "7PROGRAM" not in n)
    return u.func(None, (n, '', 0, 0, 0))


def identity(fn):
    obj, name, sec, code = fn
    return stable(name), code, [(i, k, a, stable(t[0])) for i, k, a, t in obj.rela(sec)]


def bind(im, u, group, pc, body, relocation, dest):
    off, kind, add, sym = relocation
    obj = group[pc][0]
    require(add == -4 and displacement(pc, body, off) == dest, f'operand at {pc+off:#x}')
    record = dict(offset=off, symbol=stable(sym[0]), operand=dest)
    if dest in INDIRECT:
        fragment, addr = INDIRECT[dest]
        require(kind == 9 and fragment in sym[0] and im.relative()[dest] == addr, 'indirect edge')
        record['callee'] = im.exact_fde(addr)
    elif dest == UNWIND:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2] == b'\xff\x25' and im.imports[slot] == sym[0]
                == '_Unwind_Resume', 'unwind import')
        record['import_slot'] = slot
    elif dest in TABLES or dest in LITERALS:
        require(kind == 2, 'static reference')
        owner, sec, pos = u.data(obj, sym)
        data = owner.data[sec][pos:]
        if dest in LITERALS:
            lit = LITERALS[dest]
            require(data[:len(lit)] == im.read(dest, len(lit)) == lit, 'literal')
            record['literal'] = lit.hex()
        else:
            require(pos == 0 and len(data) == 48 and data[:24] == im.read(dest, 24)
                    == struct.pack('<QQQ', 0, 16, 8), 'writer header')
            record['methods'] = []
            for i, (entry, addr) in enumerate(zip(owner.rela(sec), TABLES[dest], strict=True)):
                at, k, a, method = entry
                require((at, k, a) == (24+8*i, 1, 0) and im.relative()[dest+at] == addr, 'writer slot')
                child = u.func(owner, method)
                source = row(im, u, addr, child, 0)
                require(source['comparison']['relocation_qualified'], 'writer method')
                record['methods'].append(dict(target=addr, symbol=stable(child[1]), sha256=sha(child[3])))
    else:
        require(kind == (2 if dest in (NUMBER, LNUMBER) else 4), 'local call or function reference')
        child = u.func(obj, sym)
        require(identity(child) == identity(group[dest]), f'local callee at {pc+off:#x}')
        record.update(callee=im.exact_fde(dest), source_sha256=sha(child[3]))
    return record


def run(directory):
    im, u = image(), Units(directory, 'frames')
    read, response = root(u, '10read_bytes28'), root(u, '18read_response_with28')
    fmt = u.child(read, 2208, 'Debug')
    number = u.child(fmt, 26, 'Debug')
    header, body = u.child(read, 2015, 'read_header'), u.child(read, 3446, 'read_exact')
    elapsed, spent = u.child(read, 2909, 'measure'), u.child(read, 5003, 'measure')
    timeout = u.child(response, 1074, 'Timeout')
    timer = u.child(read, 1833, 'runtime..Timer')
    obj, _, sec, _ = read
    (_, kind, add, sym), = [r for r in obj.rela(sec) if r[0] == 3779]
    owner, store, index = u.data(obj, sym)
    require((kind, add, index) == (9, -4, 0) and '7PROGRAM' in sym[0], 'name static')
    (_, k, a, init), = owner.rela(store)
    require((k, a) == (1, 0), 'name initializer')
    program = u.func(owner, init)
    group = {
        FMT: fmt, LFMT: fmt, NUMBER: number, LNUMBER: number, PROGRAM: program,
        INNER: u.child(response, 1512, 'read_inner'), TRANSFER: u.child(response, 2053, 'transfer'),
        MEASURE: u.child(response, 2035, 'measure'), TIMEOUT: timeout,
        HEADER: header, HEADER_TIME: elapsed, BODY: body, BODY_TIME: spent,
        LH: header, LHT: elapsed, LB: body, LBT: spent, READ: read, LISTENER: read,
        TIMER: timer, LTIMER: timer, SLEEP: u.child(timeout, 197, 'Timeout'),
    }
    require(len(group[SLEEP][3]) == 96 and 'read_exact' in group[SLEEP][1], 'timer-only cleanup')
    require(identity(u.child(read, 2924, 'read_header')) == identity(header)
            and identity(u.child(read, 5019, 'read_exact')) == identity(body)
            and identity(u.child(response, 2152, 'read_inner')) == identity(group[INNER]), 'unwind')
    links = dict(BINDINGS)
    links[NUMBER] = links[LNUMBER] = [0x46ea12, 0x64dfa00, 0x455d40, 0x450b60, 0x4790cd, 0x64dfa00]
    report = dict(target_sha256=SHA256, native=observe(im), records=[], support=[], unmatched=[])
    raw, pos, tested, redirected = [], 0, 0, 0
    for pc, edges in links.items():
        fn = group[pc]
        entry = row(im, u, pc, fn, pos)
        require(entry['comparison']['relocation_qualified'], f'comparison at {pc:#x}')
        entry['bindings'] = []
        code = bytes.fromhex(entry['target'])
        masked = set()
        for r, dest in zip(fn[0].rela(fn[2]), edges, strict=True):
            masked.update(range(r[0], r[0]+4))
            entry['bindings'].append(bind(im, u, group, pc, code, r, dest))
            bad = bytearray(code)
            bad[r[0]] ^= 1
            require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'field mask')
            try:
                bind(im, u, group, pc, bad, r, dest)
            except ValueError:
                redirected += 1
            else:
                raise ValueError('redirected operand accepted')
        for off in set(range(len(code))) - masked:
            bad = bytearray(code)
            bad[off] ^= 1
            require(not compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'opcode mutation')
            tested += 1
        report['records' if pc in BINDINGS else 'support'].append(entry)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    report['controls'] = dict(unmasked=tested, redirected=redirected)
    report['summary'] = summarize([item['comparison'] for item in report['records']])
    for pc in (READ, LISTENER, TIMER, LTIMER, PROGRAM):
        fn = group[pc]
        info = row(im, u, pc, fn, pos)
        require(info['comparison'] is None, f'recheck negative {pc:#x}')
        report['unmatched'].append(info)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for file, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / file).write_text(data, encoding="utf-8")
        else:
            require((HERE / file).read_text(encoding="utf-8") == data, file+' differs')
    print(SHA256, report['summary'], report['controls'])
    print({k: len(v) for k, v in report['native'].items()})
    for key in ('records', 'support', 'unmatched'):
        for r in report[key]:
            print(key, hex(r['start']), r['end']-r['start'], r['source_size'],
                  r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')

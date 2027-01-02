"""RE-001 #3906. Check the global vote drop switch and two local codegen differences."""
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, eh_frame_records, rebuild

A = 0x36ddf40
BASE = 0x79bf90
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def disassemble(code):
    ins = {i.address: i for i in MD.disasm(code, 0)}
    if not (sum(i.size for i in ins.values()) == len(code)):
        raise AssertionError()
    return ins


def sites(table):
    # No LPStart, indirect pcrel type table, ULEB128 call-site entries.
    if not (table[:5] == bytes.fromhex('ff9b21011c')):
        raise AssertionError()
    data = iter(table[5:33])

    def integer(x):
        n = shift = 0
        while x >= 128:
            n |= (x & 127) << shift
            shift += 7
            x = next(data)
        return n | (x << shift)

    return [(integer(k), integer(next(data)), integer(next(data)), integer(next(data))) for k in data]


def rows(f):
    result = census.rows_for(f)
    for item in result:
        item['symbol'] = item['symbol'].split('.llvm.')[0]
    return result


def mapped(x):
    # Two longer sequences in the target add four and then five bytes.
    return x + 4 * (x >= 0x21c) + 5 * (x >= 0x26d)


def compare(t, frame, directory):
    hits = []
    for path in sorted(directory.rglob('vote_maps_probe-*.vote_maps-*.rcgu.o')):
        o = census.Obj(path)
        for f in o.funcs:
            if 'VoteGlobalAction' in f[0] and 'drop_in_place' in f[0] and len(f[1]) == 779:
                hits.append((o, f))
    if not (len(hits) == 3):
        raise AssertionError()
    code = t.read(A, frame['end'] - A)
    if not (len(code) == 788):
        raise AssertionError()
    for o, f in hits:
        sym, body, rel, sec, start = f
        if not (start == 0 and census.demangle([sym]) == [
            'core::ptr::drop_in_place::<vote_maps::action::VoteGlobalAction>']):
            raise AssertionError()
        if not (body == hits[0][1][1] and rows(f) == rows(hits[0][1])):
            raise AssertionError()
        raw, = [o.bytes(i) for i, h in enumerate(o.sections) if h.name == '.gcc_except_table.'+sym]
        if not (len(raw) == 40):
            raise AssertionError()
        pos, kind, ref, add = rel[0]
        if not ((pos, kind, add) == (0x21, 2, -4)):
            raise AssertionError()
        table = o.relocs[ref['st_shndx']]
        offsets = []
        for j in range(0, 440, 4):
            typ, dest, delta = table[j]
            if not (typ == 2 and dest['st_shndx'] == sec):
                raise AssertionError()
            offsets.append(delta - j)
        if o == hits[0][0]:
            first = offsets, raw
        if not ((offsets, raw) == first):
            raise AssertionError()
    print('three copies', sha256(body).hexdigest(), len(body), sha256(code).hexdigest(), len(code))
    print('raw equal at same offset', sum(x == y for x, y in zip(body, code)))
    src, dst = disassemble(body), disassemble(code)
    if not (body[0x212:0x21c].hex() == '48b81400000000000080'):
        raise AssertionError()
    if not (code[0x212:0x220].hex() == '48b800000000000000804883c814'):
        raise AssertionError()
    if not (body[0x268:0x26d].hex() == '4885f67e79'):
        raise AssertionError()
    if not (code[0x26c:0x276].hex() == '4889f048f7d8707b7379'):
        raise AssertionError()
    if not (src[0x26b].operands[0].imm == 0x2e6):
        raise AssertionError()
    if not (dst[0x272].operands[0].imm == dst[0x274].operands[0].imm == mapped(0x2e6)):
        raise AssertionError()
    for word in (0, 1, 2**63-1, 2**63, 2**63+1, 2**64-1):
        source_skip = word == 0 or word >= 2**63
        target_skip = word in (0, 2**63)
        if not ((source_skip == target_skip) == (word <= 2**63)):
            raise AssertionError()
        print('skip at +48', hex(word), source_skip, target_skip)
    fields = {d for d, *_ in rel}
    if not (len(fields) == 32):
        raise AssertionError()
    special = {0x212, 0x268, 0x26b}
    extra = {0x212, 0x21c, 0x26c, 0x26f, 0x272, 0x274}
    if not ({mapped(i) for i in set(src)-special} == set(dst)-extra):
        raise AssertionError()
    for x in set(src)-special:
        i, j = src[x], dst[mapped(x)]
        if not (mapped(x+i.size) == j.address+j.size):
            raise AssertionError()
        if x+i.size-4 in fields and i.size >= 5:
            if not (i.bytes[:-4] == j.bytes[:-4] and i.bytes[-4:] == bytes(4)):
                raise AssertionError()
            if not (i.size == j.size and i.disp_size+i.imm_size == 4):
                raise AssertionError()
        elif i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            if not (i.mnemonic == j.mnemonic and i.bytes[:-i.imm_size] == j.bytes[:-j.imm_size]):
                raise AssertionError()
            if not (mapped(i.operands[0].imm) == j.operands[0].imm):
                raise AssertionError()
        else:
            if not (i.bytes == j.bytes):
                raise AssertionError()
    print('instructions', len(src), len(dst), 'ordinary pairs', len(src)-len(special))
    if not (A+0x25+dst[0x1e].disp == BASE):
        raise AssertionError()
    targets = [BASE+y-A for y in struct.unpack('<110i', t.read(BASE, 440))]
    def check(labels):
        for x, y in zip(offsets, labels, strict=True):
            if not (x in src and y in dst and mapped(x) == y):
                raise AssertionError()
    check(targets)
    print('table', hex(BASE), len(targets), len(set(targets)), ' '.join(
        f'{x:x}/{y:x}' for x, y in zip(offsets, targets)))
    if not (len(set(targets)) == 30):
        raise AssertionError()
    if not (targets[80] == 0x24a and targets[94] == 0x212):
        raise AssertionError()
    wrong = targets.copy()
    wrong[80] = targets[94]
    try:
        check(wrong)
    except AssertionError:
        print('rejected slot 80 redirected to 94')
    else:
        raise AssertionError
    linked = t.read(frame['lsda'], len(raw))
    print('LSDA', raw.hex(), linked.hex())
    if not (raw[33:] == linked[33:]):
        raise AssertionError()
    for (x, size, pad, act), hit in zip(sites(raw), sites(linked), strict=True):
        if not (hit == (mapped(x), mapped(x+size)-mapped(x), mapped(pad), act)):
            raise AssertionError()
    names = census.demangle([s.name or o.sections[s['st_shndx']].name.removeprefix('.text.')
                             for _, _, s, _ in rel])
    seen = {}
    for (x, k, _, add), name in zip(rel[1:], names[1:], strict=True):
        if not (k in (4, 9) and add == -4):
            raise AssertionError()
        i, = [i for i in src.values() if i.address+i.size == x+4 and i.size >= 5]
        if not (i.mnemonic in ('jmp', 'call')):
            raise AssertionError()
        y = mapped(x)
        ref = A+y+4+struct.unpack_from('<i', code, y)[0]
        d = t.rel[ref] if k == 9 else ref
        if not (seen.setdefault(name, d) == d):
            raise AssertionError()
        if name == '_Unwind_Resume':
            if not (d == 0x63f0a50):
                raise AssertionError()
        else:
            if not (d in t.fde):
                raise AssertionError()
        if k == 9:
            if not ((ref, d) in ((0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab))):
                raise AssertionError()
        print(hex(x), hex(y), i.mnemonic, k, hex(ref), hex(d), name)
    if not (len(seen) == len(set(seen.values())) == 25):
        raise AssertionError()
    print('bindings', len(seen), len(set(seen.values())))
    return body, offsets, raw, seen


if __name__ == '__main__':
    if not (__debug__ and len(sys.argv) == 3):
        raise AssertionError()
    a, b = map(Path, sys.argv[1:])
    if not (not a.samefile(b)):
        raise AssertionError()
    t = census.Target()
    print('node115', sha256(t.raw).hexdigest())
    if not (rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'):
        raise AssertionError()
    frame, = [f for f in eh_frame_records(t.raw)[1] if f['start'] == A]
    for caller, sites_in in [(0x3739a70, [0x3739cd6, 0x3739da0]),
                             (0x3744b40, [0x3744e7d, 0x3744f69])]:
        for pc in sites_in:
            if not (caller <= pc <= t.fde[caller]-5):
                raise AssertionError()
            if not (t.read(pc, 5) == b'\xe8'+struct.pack('<i', A-pc-5)):
                raise AssertionError()
            print(hex(caller), hex(pc), t.read(pc, 5).hex(), hex(A))
    if not (compare(t, frame, a) == compare(t, frame, b)):
        raise AssertionError()
